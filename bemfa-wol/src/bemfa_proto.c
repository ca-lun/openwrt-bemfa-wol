#define _GNU_SOURCE
#include "bemfa_wol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#define IO_BUF_SIZE 8192
#define CONNECT_TIMEOUT_MS 10000

struct bemfa_client {
	const app_config_t *cfg;
	int fd;
	SSL_CTX *ssl_ctx;
	SSL *ssl;
	bool connected;
	uint16_t next_pkt_id;
	int64_t last_rx_ms;

	uint8_t rx_buf[IO_BUF_SIZE];
	size_t rx_len;
};

static void set_nonblocking(int fd, bool nb)
{
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0) return;
	if (nb)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	else
		fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
}

static void enable_tcp_keepalive(int fd)
{
	int one = 1;
	int idle = 30;
	int intvl = 10;
	int cnt = 3;
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
}

static int tcp_connect_timeout(const char *host, int port, int timeout_ms,
                               char *errbuf, size_t errlen)
{
	struct addrinfo hints, *res = NULL, *rp;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	char port_str[16];
	snprintf(port_str, sizeof(port_str), "%d", port);

	int gai = getaddrinfo(host, port_str, &hints, &res);
	if (gai != 0) {
		snprintf(errbuf, errlen, "DNS lookup failed for %s: %s", host, gai_strerror(gai));
		return -1;
	}

	int last_err = 0;
	int fd = -1;

	for (rp = res; rp != NULL; rp = rp->ai_next) {
		fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
		if (fd < 0) {
			last_err = errno;
			continue;
		}

		set_nonblocking(fd, true);
		int rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
		if (rc == 0) {
			enable_tcp_keepalive(fd);
			freeaddrinfo(res);
			return fd;
		}
		if (errno == EINPROGRESS) {
			struct pollfd pfd = { .fd = fd, .events = POLLOUT };
			int pr = poll(&pfd, 1, timeout_ms);
			if (pr > 0) {
				int so_err = 0;
				socklen_t slen = sizeof(so_err);
				if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
					enable_tcp_keepalive(fd);
					freeaddrinfo(res);
					return fd;
				}
				last_err = so_err ? so_err : ECONNREFUSED;
			} else if (pr == 0) {
				last_err = ETIMEDOUT;
			} else {
				last_err = errno;
			}
		} else {
			last_err = errno;
		}

		close(fd);
		fd = -1;
	}

	freeaddrinfo(res);
	snprintf(errbuf, errlen, "TCP connect to %s:%d failed: %s",
	         host, port, strerror(last_err ? last_err : ECONNREFUSED));
	return -1;
}

static int io_write_all(bemfa_client_t *cli, const uint8_t *data, size_t len, int timeout_ms)
{
	size_t sent = 0;
	int64_t deadline = monotonic_ms() + timeout_ms;

	while (sent < len) {
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0)
			return -1;

		if (cli->ssl) {
			int n = SSL_write(cli->ssl, data + sent, (int)(len - sent));
			if (n > 0) {
				sent += (size_t)n;
				continue;
			}
			int err = SSL_get_error(cli->ssl, n);
			if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
				struct pollfd pfd = {
					.fd = cli->fd,
					.events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT
				};
				if (poll(&pfd, 1, (int)rem) <= 0)
					return -1;
				continue;
			}
			return -1;
		} else {
			ssize_t n = send(cli->fd, data + sent, len - sent, MSG_NOSIGNAL);
			if (n > 0) {
				sent += (size_t)n;
				continue;
			}
			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = cli->fd, .events = POLLOUT };
				if (poll(&pfd, 1, (int)rem) <= 0)
					return -1;
				continue;
			}
			return -1;
		}
	}
	return 0;
}

static ssize_t io_read_some(bemfa_client_t *cli, uint8_t *buf, size_t max_len)
{
	if (cli->ssl) {
		int n = SSL_read(cli->ssl, buf, (int)max_len);
		if (n > 0)
			return n;
		int err = SSL_get_error(cli->ssl, n);
		if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
			return 0;
		return -1;
	} else {
		ssize_t n = recv(cli->fd, buf, max_len, 0);
		if (n > 0)
			return n;
		if (n == 0)
			return -1;
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return 0;
		return -1;
	}
}

static int io_read_exact_timeout(bemfa_client_t *cli, uint8_t *buf, size_t need, int timeout_ms)
{
	size_t got = 0;
	int64_t deadline = monotonic_ms() + timeout_ms;

	while (got < need) {
		ssize_t n = io_read_some(cli, buf + got, need - got);
		if (n < 0)
			return -1;
		if (n > 0) {
			got += (size_t)n;
			continue;
		}
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0)
			return -1;
		struct pollfd pfd = { .fd = cli->fd, .events = POLLIN };
		if (poll(&pfd, 1, (int)rem) <= 0)
			return -1;
	}
	return 0;
}

/* MQTT 3.1.1 wire helpers */
static size_t mqtt_encode_rem_len(uint8_t out[4], size_t len)
{
	size_t idx = 0;
	do {
		uint8_t b = (uint8_t)(len % 128);
		len /= 128;
		if (len > 0)
			b |= 0x80;
		out[idx++] = b;
	} while (len > 0 && idx < 4);
	return idx;
}

static int mqtt_decode_rem_len(const uint8_t *buf, size_t avail,
                               size_t *rem_len_out, size_t *hdr_bytes_out)
{
	size_t mult = 1;
	size_t val = 0;
	size_t idx = 1; /* byte 0 is fixed header type/flags */

	while (idx < avail && idx <= 4) {
		uint8_t b = buf[idx++];
		val += (size_t)(b & 0x7F) * mult;
		if ((b & 0x80) == 0) {
			*rem_len_out = val;
			*hdr_bytes_out = idx;
			return 1; /* complete */
		}
		mult *= 128;
	}
	if (idx > 4)
		return -1; /* malformed */
	return 0; /* need more bytes */
}

static uint16_t next_mqtt_pkt_id(bemfa_client_t *cli)
{
	cli->next_pkt_id++;
	if (cli->next_pkt_id == 0)
		cli->next_pkt_id = 1;
	return cli->next_pkt_id;
}

static int mqtt_handshake(bemfa_client_t *cli, char *errbuf, size_t errlen)
{
	size_t cid_len = strlen(cli->cfg->uid);
	if (cid_len == 0 || cid_len > 120) {
		snprintf(errbuf, errlen, "Invalid Bemfa UID length");
		return -1;
	}

	uint8_t var_hdr[10] = {
		0x00, 0x04, 'M', 'Q', 'T', 'T',
		0x04,       /* MQTT 3.1.1 */
		0x02,       /* Clean Session = 1 */
		(uint8_t)((cli->cfg->keepalive >> 8) & 0xFF),
		(uint8_t)(cli->cfg->keepalive & 0xFF)
	};

	size_t rem_len = sizeof(var_hdr) + 2 + cid_len;
	uint8_t pkt[256];
	size_t pos = 0;
	pkt[pos++] = 0x10; /* CONNECT */
	pos += mqtt_encode_rem_len(pkt + pos, rem_len);
	memcpy(pkt + pos, var_hdr, sizeof(var_hdr));
	pos += sizeof(var_hdr);
	pkt[pos++] = (uint8_t)((cid_len >> 8) & 0xFF);
	pkt[pos++] = (uint8_t)(cid_len & 0xFF);
	memcpy(pkt + pos, cli->cfg->uid, cid_len);
	pos += cid_len;

	if (io_write_all(cli, pkt, pos, 5000) < 0) {
		snprintf(errbuf, errlen, "Failed to send MQTT CONNECT");
		return -1;
	}

	uint8_t connack[4];
	if (io_read_exact_timeout(cli, connack, 4, 8000) < 0) {
		snprintf(errbuf, errlen, "Timed out waiting for MQTT CONNACK");
		return -1;
	}

	if (connack[0] != 0x20 || connack[1] != 0x02) {
		snprintf(errbuf, errlen, "Unexpected MQTT CONNACK header: 0x%02x 0x%02x",
		         connack[0], connack[1]);
		return -1;
	}
	if (connack[3] != 0x00) {
		snprintf(errbuf, errlen, "MQTT broker rejected connection (code %u)", connack[3]);
		return -1;
	}

	return 0;
}

bemfa_client_t *bemfa_client_new(const app_config_t *cfg)
{
	bemfa_client_t *cli = calloc(1, sizeof(*cli));
	if (!cli) return NULL;
	cli->cfg = cfg;
	cli->fd = -1;
	cli->next_pkt_id = 1;
	return cli;
}

void bemfa_client_disconnect(bemfa_client_t *cli)
{
	if (!cli) return;

	if (cli->ssl) {
		SSL_shutdown(cli->ssl);
		SSL_free(cli->ssl);
		cli->ssl = NULL;
	}
	if (cli->ssl_ctx) {
		SSL_CTX_free(cli->ssl_ctx);
		cli->ssl_ctx = NULL;
	}
	if (cli->fd >= 0) {
		close(cli->fd);
		cli->fd = -1;
	}
	cli->connected = false;
	cli->rx_len = 0;
}

void bemfa_client_free(bemfa_client_t *cli)
{
	if (!cli) return;
	bemfa_client_disconnect(cli);
	free(cli);
}

static int setup_tls(bemfa_client_t *cli, char *errbuf, size_t errlen)
{
	cli->ssl_ctx = SSL_CTX_new(TLS_client_method());
	if (!cli->ssl_ctx) {
		snprintf(errbuf, errlen, "SSL_CTX_new failed");
		return -1;
	}

	SSL_CTX_set_min_proto_version(cli->ssl_ctx, TLS1_2_VERSION);

	if (!cli->cfg->tls_insecure) {
		if (cli->cfg->ca_file[0]) {
			if (SSL_CTX_load_verify_locations(cli->ssl_ctx, cli->cfg->ca_file, NULL) != 1) {
				snprintf(errbuf, errlen, "Failed to load CA file: %s", cli->cfg->ca_file);
				return -1;
			}
		} else {
			SSL_CTX_set_default_verify_paths(cli->ssl_ctx);
			if (access("/etc/ssl/certs/ca-certificates.crt", R_OK) == 0)
				SSL_CTX_load_verify_locations(cli->ssl_ctx, "/etc/ssl/certs/ca-certificates.crt", NULL);
		}
		SSL_CTX_set_verify(cli->ssl_ctx, SSL_VERIFY_PEER, NULL);
	} else {
		SSL_CTX_set_verify(cli->ssl_ctx, SSL_VERIFY_NONE, NULL);
	}

	cli->ssl = SSL_new(cli->ssl_ctx);
	if (!cli->ssl) {
		snprintf(errbuf, errlen, "SSL_new failed");
		return -1;
	}

	SSL_set_fd(cli->ssl, cli->fd);
	SSL_set_tlsext_host_name(cli->ssl, cli->cfg->host);

	if (!cli->cfg->tls_insecure) {
		X509_VERIFY_PARAM *param = SSL_get0_param(cli->ssl);
		struct in_addr ipv4;
		struct in6_addr ipv6;
		if (inet_pton(AF_INET, cli->cfg->host, &ipv4) == 1 ||
		    inet_pton(AF_INET6, cli->cfg->host, &ipv6) == 1) {
			X509_VERIFY_PARAM_set1_ip_asc(param, cli->cfg->host);
		} else {
			X509_VERIFY_PARAM_set1_host(param, cli->cfg->host, 0);
		}
	}

	int64_t deadline = monotonic_ms() + CONNECT_TIMEOUT_MS;
	while (true) {
		int rc = SSL_connect(cli->ssl);
		if (rc == 1)
			break;

		int err = SSL_get_error(cli->ssl, rc);
		if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
			int64_t rem = deadline - monotonic_ms();
			if (rem <= 0) {
				snprintf(errbuf, errlen, "TLS handshake timed out");
				return -1;
			}
			struct pollfd pfd = {
				.fd = cli->fd,
				.events = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT
			};
			if (poll(&pfd, 1, (int)rem) <= 0) {
				snprintf(errbuf, errlen, "TLS handshake poll failed");
				return -1;
			}
			continue;
		}

		unsigned long e = ERR_get_error();
		long vres = SSL_get_verify_result(cli->ssl);
		if (!cli->cfg->tls_insecure && vres != X509_V_OK) {
			snprintf(errbuf, errlen, "TLS certificate verify failed: %s",
			         X509_verify_cert_error_string(vres));
		} else {
			char ssl_err[128] = {0};
			ERR_error_string_n(e, ssl_err, sizeof(ssl_err));
			snprintf(errbuf, errlen, "TLS handshake failed: %s", ssl_err[0] ? ssl_err : "unknown");
		}
		return -1;
	}

	return 0;
}

int bemfa_client_connect(bemfa_client_t *cli, char *errbuf, size_t errlen)
{
	bemfa_client_disconnect(cli);
	if (errbuf && errlen > 0) errbuf[0] = '\0';

	cli->fd = tcp_connect_timeout(cli->cfg->host, cli->cfg->port,
	                              CONNECT_TIMEOUT_MS, errbuf, errlen);
	if (cli->fd < 0)
		return -1;

	if (cli->cfg->proto == PROTO_MQTT_TLS) {
		if (setup_tls(cli, errbuf, errlen) < 0) {
			bemfa_client_disconnect(cli);
			return -1;
		}
	}

	if (cli->cfg->proto == PROTO_MQTT_TLS || cli->cfg->proto == PROTO_MQTT) {
		if (mqtt_handshake(cli, errbuf, errlen) < 0) {
			bemfa_client_disconnect(cli);
			return -1;
		}
	}

	cli->connected = true;
	cli->last_rx_ms = monotonic_ms();
	return 0;
}

bool bemfa_client_is_connected(const bemfa_client_t *cli)
{
	return cli && cli->connected;
}

int bemfa_client_fd(const bemfa_client_t *cli)
{
	return (cli && cli->connected) ? cli->fd : -1;
}

bool bemfa_client_has_pending_read(const bemfa_client_t *cli)
{
	return (cli && cli->connected && cli->ssl && SSL_pending(cli->ssl) > 0);
}

int64_t bemfa_client_last_rx_ms(const bemfa_client_t *cli)
{
	return cli ? cli->last_rx_ms : 0;
}

static bool topic_already_listed(const char *topics[], int count, const char *t)
{
	for (int i = 0; i < count; i++) {
		if (strcmp(topics[i], t) == 0)
			return true;
	}
	return false;
}

int bemfa_client_subscribe_all(bemfa_client_t *cli, const app_config_t *cfg)
{
	if (!cli || !cli->connected)
		return -1;

	const char *topics[MAX_DEVICES];
	int count = 0;

	for (int i = 0; i < cfg->device_count; i++) {
		const wol_device_t *d = &cfg->devices[i];
		if (!d->enabled || !d->topic[0])
			continue;
		if (!topic_already_listed(topics, count, d->topic))
			topics[count++] = d->topic;
	}

	if (count == 0)
		return 0;

	if (cli->cfg->proto == PROTO_TCP) {
		/* Bemfa TCP allows up to 8 topics per cmd=1 line */
		for (int i = 0; i < count; i += 8) {
			char line[1024];
			int pos = snprintf(line, sizeof(line), "cmd=1&uid=%s&topic=", cfg->uid);
			for (int j = i; j < count && j < i + 8; j++) {
				pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
				                "%s%s", (j > i) ? "," : "", topics[j]);
			}
			pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "\r\n");
			if (pos <= 0 || (size_t)pos >= sizeof(line))
				return -1;
			if (io_write_all(cli, (const uint8_t *)line, (size_t)pos, 5000) < 0)
				return -1;
		}
		return 0;
	}

	/* MQTT SUBSCRIBE packet */
	uint8_t payload[4096];
	size_t plen = 0;
	uint16_t pid = next_mqtt_pkt_id(cli);
	payload[plen++] = (uint8_t)((pid >> 8) & 0xFF);
	payload[plen++] = (uint8_t)(pid & 0xFF);

	for (int i = 0; i < count; i++) {
		size_t tlen = strlen(topics[i]);
		if (plen + 2 + tlen + 1 > sizeof(payload))
			return -1;
		payload[plen++] = (uint8_t)((tlen >> 8) & 0xFF);
		payload[plen++] = (uint8_t)(tlen & 0xFF);
		memcpy(payload + plen, topics[i], tlen);
		plen += tlen;
		payload[plen++] = 0x00; /* QoS 0 */
	}

	uint8_t hdr[5];
	hdr[0] = 0x82; /* SUBSCRIBE (required flags 0010) */
	size_t hlen = 1 + mqtt_encode_rem_len(hdr + 1, plen);

	if (io_write_all(cli, hdr, hlen, 5000) < 0)
		return -1;
	if (io_write_all(cli, payload, plen, 5000) < 0)
		return -1;

	return 0;
}

int bemfa_client_publish_up(bemfa_client_t *cli, const char *topic, const char *msg)
{
	if (!cli || !cli->connected || !topic || !topic[0] || !msg)
		return -1;

	char up_topic[MAX_STR_LEN + 8];
	snprintf(up_topic, sizeof(up_topic), "%s/up", topic);

	if (cli->cfg->proto == PROTO_TCP) {
		char line[512];
		int n = snprintf(line, sizeof(line), "cmd=2&uid=%s&topic=%s&msg=%s\r\n",
		                 cli->cfg->uid, up_topic, msg);
		if (n <= 0 || (size_t)n >= sizeof(line))
			return -1;
		return io_write_all(cli, (const uint8_t *)line, (size_t)n, 5000);
	}

	/* MQTT PUBLISH (QoS 0) */
	size_t tlen = strlen(up_topic);
	size_t mlen = strlen(msg);
	size_t rem_len = 2 + tlen + mlen;
	if (rem_len > 1024)
		return -1;

	uint8_t pkt[1040];
	size_t pos = 0;
	pkt[pos++] = 0x30; /* PUBLISH QoS 0, retain 0 */
	pos += mqtt_encode_rem_len(pkt + pos, rem_len);
	pkt[pos++] = (uint8_t)((tlen >> 8) & 0xFF);
	pkt[pos++] = (uint8_t)(tlen & 0xFF);
	memcpy(pkt + pos, up_topic, tlen);
	pos += tlen;
	memcpy(pkt + pos, msg, mlen);
	pos += mlen;

	return io_write_all(cli, pkt, pos, 5000);
}

int bemfa_client_send_heartbeat(bemfa_client_t *cli)
{
	if (!cli || !cli->connected)
		return -1;

	if (cli->cfg->proto == PROTO_TCP) {
		const char *ping = "ping\r\n";
		return io_write_all(cli, (const uint8_t *)ping, strlen(ping), 5000);
	}

	const uint8_t pingreq[2] = { 0xC0, 0x00 };
	return io_write_all(cli, pingreq, sizeof(pingreq), 5000);
}

static void handle_tcp_line(char *line, bemfa_msg_cb_t cb, void *userdata)
{
	/* Strip trailing \r\n */
	size_t len = strlen(line);
	while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n'))
		line[--len] = '\0';

	if (len == 0)
		return;

	char cmd[16] = {0};
	char topic[MAX_STR_LEN] = {0};
	char msg[MAX_STR_LEN] = {0};

	char *saveptr = NULL;
	char *tok = strtok_r(line, "&", &saveptr);
	while (tok) {
		char *eq = strchr(tok, '=');
		if (eq) {
			*eq = '\0';
			const char *k = tok;
			const char *v = eq + 1;
			if (strcmp(k, "cmd") == 0)
				snprintf(cmd, sizeof(cmd), "%s", v);
			else if (strcmp(k, "topic") == 0)
				snprintf(topic, sizeof(topic), "%s", v);
			else if (strcmp(k, "msg") == 0)
				snprintf(msg, sizeof(msg), "%s", v);
		}
		tok = strtok_r(NULL, "&", &saveptr);
	}

	if (strcmp(cmd, "2") == 0 && topic[0] && msg[0]) {
		size_t tlen = strlen(topic);
		if (tlen >= 3 && strcmp(topic + tlen - 3, "/up") == 0)
			return;
		if (cb)
			cb(topic, msg, userdata);
	}
}

static int process_tcp_buffer(bemfa_client_t *cli, bemfa_msg_cb_t cb, void *userdata)
{
	while (cli->rx_len > 0) {
		uint8_t *nl = memchr(cli->rx_buf, '\n', cli->rx_len);
		if (!nl) {
			if (cli->rx_len >= sizeof(cli->rx_buf) - 1) {
				/* Oversized line; discard */
				cli->rx_len = 0;
			}
			break;
		}
		size_t line_len = (size_t)(nl - cli->rx_buf) + 1;
		char line[1024];
		size_t copy_len = (line_len < sizeof(line) - 1) ? line_len : sizeof(line) - 1;
		memcpy(line, cli->rx_buf, copy_len);
		line[copy_len] = '\0';

		size_t rem = cli->rx_len - line_len;
		if (rem > 0)
			memmove(cli->rx_buf, cli->rx_buf + line_len, rem);
		cli->rx_len = rem;

		handle_tcp_line(line, cb, userdata);
	}
	return 0;
}

static int process_mqtt_buffer(bemfa_client_t *cli, bemfa_msg_cb_t cb, void *userdata)
{
	while (cli->rx_len >= 2) {
		size_t rem_len = 0, hdr_len = 0;
		int dec = mqtt_decode_rem_len(cli->rx_buf, cli->rx_len, &rem_len, &hdr_len);
		if (dec < 0)
			return -1;
		if (dec == 0)
			break;

		size_t total_len = hdr_len + rem_len;
		if (total_len > sizeof(cli->rx_buf))
			return -1;
		if (cli->rx_len < total_len)
			break;

		uint8_t pkt_type = (cli->rx_buf[0] >> 4) & 0x0F;
		uint8_t flags = cli->rx_buf[0] & 0x0F;
		const uint8_t *body = cli->rx_buf + hdr_len;

		if (pkt_type == 3) { /* PUBLISH */
			uint8_t qos = (flags >> 1) & 0x03;
			if (rem_len >= 2) {
				size_t tlen = ((size_t)body[0] << 8) | body[1];
				size_t pos = 2 + tlen;
				if (pos <= rem_len) {
					char topic[MAX_STR_LEN];
					size_t tc = (tlen < sizeof(topic) - 1) ? tlen : sizeof(topic) - 1;
					memcpy(topic, body + 2, tc);
					topic[tc] = '\0';

					uint16_t pid = 0;
					if (qos > 0) {
						if (pos + 2 <= rem_len) {
							pid = (uint16_t)(((uint16_t)body[pos] << 8) | body[pos + 1]);
							pos += 2;
						} else {
							pos = rem_len;
						}
					}

					if (qos == 1 && pid != 0) {
						uint8_t puback[4] = { 0x40, 0x02, (uint8_t)(pid >> 8), (uint8_t)(pid & 0xFF) };
						io_write_all(cli, puback, sizeof(puback), 2000);
					}

					size_t mlen = rem_len - pos;
					char msg[MAX_STR_LEN];
					size_t mc = (mlen < sizeof(msg) - 1) ? mlen : sizeof(msg) - 1;
					memcpy(msg, body + pos, mc);
					msg[mc] = '\0';

					while (mc > 0 && isspace((unsigned char)msg[mc - 1]))
						msg[--mc] = '\0';

					size_t top_len = strlen(topic);
					if (!(top_len >= 3 && strcmp(topic + top_len - 3, "/up") == 0)) {
						if (cb && msg[0])
							cb(topic, msg, userdata);
					}
				}
			}
		} else if (pkt_type == 13) { /* PINGRESP */
			/* rx_ms already updated */
		} else if (pkt_type == 9) { /* SUBACK */
			log_msg(LOG_DEBUG, "Received MQTT SUBACK");
		}

		size_t leftover = cli->rx_len - total_len;
		if (leftover > 0)
			memmove(cli->rx_buf, cli->rx_buf + total_len, leftover);
		cli->rx_len = leftover;
	}
	return 0;
}

int bemfa_client_process_read(bemfa_client_t *cli, bemfa_msg_cb_t cb, void *userdata)
{
	if (!cli || !cli->connected)
		return -1;

	bool read_any = false;
	while (cli->rx_len < sizeof(cli->rx_buf) - 1) {
		ssize_t n = io_read_some(cli, cli->rx_buf + cli->rx_len,
		                         sizeof(cli->rx_buf) - 1 - cli->rx_len);
		if (n < 0)
			return -1;
		if (n == 0)
			break;
		cli->rx_len += (size_t)n;
		read_any = true;
		if (!cli->ssl || SSL_pending(cli->ssl) == 0)
			break;
	}

	if (read_any) {
		cli->last_rx_ms = monotonic_ms();
		if (cli->cfg->proto == PROTO_TCP)
			return process_tcp_buffer(cli, cb, userdata);
		return process_mqtt_buffer(cli, cb, userdata);
	}
	return 0;
}
