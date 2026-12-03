#define _GNU_SOURCE
#include "bemfa_wol.h"

#include <errno.h>
#include <getopt.h>
#include <libgen.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reload = 0;
static bool g_log_stderr = false;

int64_t monotonic_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

void log_init(bool use_stderr)
{
	g_log_stderr = use_stderr;
	if (!use_stderr)
		openlog("bemfa-wol", LOG_PID, LOG_DAEMON);
}

void log_msg(int prio, const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	if (g_log_stderr) {
		const char *lvl = "INFO";
		if (prio <= LOG_ERR) lvl = "ERR";
		else if (prio == LOG_WARNING) lvl = "WARN";
		else if (prio >= LOG_DEBUG) lvl = "DBG";
		fprintf(stderr, "[bemfa-wol] %s: %s\n", lvl, buf);
		fflush(stderr);
	} else {
		syslog(prio, "%s", buf);
	}
}

static void handle_signal(int sig)
{
	if (sig == SIGINT || sig == SIGTERM) {
		g_running = 0;
	} else if (sig == SIGHUP) {
		g_reload = 1;
	} else if (sig == SIGCHLD) {
		int saved = errno;
		while (waitpid(-1, NULL, WNOHANG) > 0) {}
		errno = saved;
	}
}

static void setup_signals(void)
{
	signal(SIGPIPE, SIG_IGN);

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGCHLD, &sa, NULL);
}

typedef struct {
	app_config_t cfg;
	bemfa_client_t *cli;
	cloud_state_t cloud_state;
	time_t connected_since;
	time_t last_msg_ts;
	char last_error[160];
	bool status_dirty;
} daemon_ctx_t;

static bool has_any_bemfa_topic(const app_config_t *cfg)
{
	if (!cfg->enabled || !cfg->uid[0])
		return false;
	for (int i = 0; i < cfg->device_count; i++) {
		if (cfg->devices[i].enabled && cfg->devices[i].topic[0])
			return true;
	}
	return false;
}

static void publish_device_status(daemon_ctx_t *ctx, wol_device_t *dev, bool online, bool force)
{
	if (!dev->sync_status || !dev->topic[0])
		return;
	if (!bemfa_client_is_connected(ctx->cli))
		return;
	if (!force && dev->last_reported_valid && dev->last_reported_online == online)
		return;

	const char *msg = online ? "on" : "off";
	if (bemfa_client_publish_up(ctx->cli, dev->topic, msg) == 0) {
		dev->last_reported_valid = true;
		dev->last_reported_online = online;
		log_msg(LOG_INFO, "Synced status '%s' to %s/up (%s)", msg, dev->topic, dev->name);
	} else {
		log_msg(LOG_WARNING, "Failed to sync status '%s' to %s/up", msg, dev->topic);
	}
}

static int trigger_wake_device(daemon_ctx_t *ctx, wol_device_t *dev, const char *source,
                               char *errbuf, size_t errlen)
{
	if (!dev->mac_valid) {
		snprintf(errbuf, errlen, "Invalid MAC address for device %.64s", dev->name);
		log_msg(LOG_ERR, "%s", errbuf);
		return -1;
	}

	int64_t now_ms = monotonic_ms();
	if (dev->cooldown > 0 && dev->last_wake_mono_ms > 0 &&
	    (now_ms - dev->last_wake_mono_ms) < (int64_t)dev->cooldown * 1000LL) {
		log_msg(LOG_INFO, "Wake suppressed by cooldown (%ds) for %s (%s)",
		        dev->cooldown, dev->name, source);
		if (errbuf && errlen > 0)
			snprintf(errbuf, errlen, "Suppressed by %ds cooldown", dev->cooldown);
		return 0;
	}

	int rc = wol_send(dev->mac, dev->iface, dev->broadcast, dev->wol_port,
	                  dev->repeat, dev->send_l2, errbuf, errlen);
	if (rc != 0) {
		log_msg(LOG_ERR, "WOL failed for %s (%s): %s", dev->name, dev->mac_str, errbuf);
		return -1;
	}

	dev->last_wake_mono_ms = now_ms;
	dev->last_wake_ts = time(NULL);
	log_msg(LOG_INFO, "Sent WOL magic packet to %s (%s) via %s [source=%s]",
	        dev->name, dev->mac_str,
	        dev->broadcast[0] ? dev->broadcast : (dev->iface[0] ? dev->iface : "broadcast"),
	        source);

	/* Enter boot grace period unless device is already known online */
	if (dev->status_check && dev->probe_mode != PROBE_NONE && dev->grace_period > 0) {
		if (dev->state != DEV_STATE_ONLINE) {
			dev->state = DEV_STATE_GRACE;
			dev->miss_count = 0;
			dev->grace_until_ms = now_ms + (int64_t)dev->grace_period * 1000LL;
			/* Probe quickly during boot grace window to detect boot completion promptly */
			int quick = dev->probe_interval < 5 ? dev->probe_interval : 5;
			dev->next_probe_ms = now_ms + (int64_t)quick * 1000LL;
			log_msg(LOG_INFO, "Device %s entered %ds boot grace period",
			        dev->name, dev->grace_period);
		}
	}

	ctx->status_dirty = true;
	return 0;
}

static void run_off_cmd_async(const wol_device_t *dev)
{
	if (!dev->off_cmd[0])
		return;

	/*
	 * Security note: off_cmd is strictly loaded from local root-owned UCI config,
	 * never constructed from incoming cloud messages.
	 */
	log_msg(LOG_INFO, "Executing configured off command for %s", dev->name);

	pid_t pid = fork();
	if (pid == 0) {
		setsid();
		execl("/bin/sh", "sh", "-c", dev->off_cmd, (char *)NULL);
		_exit(127);
	} else if (pid < 0) {
		log_msg(LOG_ERR, "fork() failed for off_cmd on %s: %s", dev->name, strerror(errno));
	}
}

static void on_bemfa_message(const char *topic, const char *msg, void *userdata)
{
	daemon_ctx_t *ctx = (daemon_ctx_t *)userdata;
	ctx->last_msg_ts = time(NULL);
	ctx->status_dirty = true;

	log_msg(LOG_INFO, "Cloud message received: topic=%s msg=%s", topic, msg);

	for (int i = 0; i < ctx->cfg.device_count; i++) {
		wol_device_t *d = &ctx->cfg.devices[i];
		if (!d->enabled || !d->topic[0] || strcmp(d->topic, topic) != 0)
			continue;

		if (strcasecmp(msg, d->wake_msg) == 0) {
			char err[128] = {0};
			trigger_wake_device(ctx, d, "bemfa", err, sizeof(err));
		} else if (d->off_msg[0] && strcasecmp(msg, d->off_msg) == 0) {
			if (d->off_cmd[0]) {
				run_off_cmd_async(d);
			} else {
				log_msg(LOG_INFO, "Received off message '%s' for %s (no off_cmd configured)",
				        msg, d->name);
			}
		}
	}
}

static void run_device_probe(daemon_ctx_t *ctx, wol_device_t *dev, int64_t now_ms)
{
	if (!dev->enabled || !dev->status_check || dev->probe_mode == PROBE_NONE)
		return;

	bool online = probe_device(&ctx->cfg, dev);
	dev_state_t prev = dev->state;

	if (online) {
		dev->miss_count = 0;
		dev->grace_until_ms = 0;
		dev->last_seen_ts = time(NULL);
		dev->state = DEV_STATE_ONLINE;
		dev->next_probe_ms = now_ms + (int64_t)dev->probe_interval * 1000LL;

		if (prev != DEV_STATE_ONLINE) {
			log_msg(LOG_INFO, "Device %s (%s) is now ONLINE",
			        dev->name, dev->ip[0] ? dev->ip : dev->resolved_ip);
			ctx->status_dirty = true;
		}
		publish_device_status(ctx, dev, true, prev == DEV_STATE_UNKNOWN);
	} else {
		if (dev->state == DEV_STATE_GRACE) {
			if (now_ms < dev->grace_until_ms) {
				int quick = dev->probe_interval < 5 ? dev->probe_interval : 5;
				dev->next_probe_ms = now_ms + (int64_t)quick * 1000LL;
				ctx->status_dirty = true;
				return;
			}
			/* Grace period expired without host coming online */
			log_msg(LOG_INFO, "Boot grace period expired for %s; marking OFFLINE", dev->name);
			dev->state = DEV_STATE_OFFLINE;
			dev->miss_count = dev->offline_threshold;
			dev->grace_until_ms = 0;
			dev->next_probe_ms = now_ms + (int64_t)dev->probe_interval * 1000LL;
			ctx->status_dirty = true;
			publish_device_status(ctx, dev, false, true);
			return;
		}

		dev->next_probe_ms = now_ms + (int64_t)dev->probe_interval * 1000LL;
		if (dev->state == DEV_STATE_UNKNOWN) {
			dev->miss_count++;
			if (dev->miss_count >= dev->offline_threshold) {
				dev->state = DEV_STATE_OFFLINE;
				log_msg(LOG_INFO, "Device %s initial state: OFFLINE", dev->name);
				ctx->status_dirty = true;
				publish_device_status(ctx, dev, false, true);
			}
		} else if (dev->state == DEV_STATE_ONLINE) {
			dev->miss_count++;
			if (dev->miss_count >= dev->offline_threshold) {
				dev->state = DEV_STATE_OFFLINE;
				log_msg(LOG_INFO, "Device %s is now OFFLINE (%d consecutive misses)",
				        dev->name, dev->miss_count);
				ctx->status_dirty = true;
				publish_device_status(ctx, dev, false, false);
			}
		}
	}
}

static int setup_ctrl_socket(const char *path)
{
	if (!path || !path[0])
		return -1;

	char dir_buf[MAX_PATH_LEN];
	snprintf(dir_buf, sizeof(dir_buf), "%s", path);
	mkdir(dirname(dir_buf), 0755);
	unlink(path);

	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	if (strlen(path) >= sizeof(sun.sun_path)) {
		log_msg(LOG_WARNING, "Ctrl socket path too long: %s", path);
		close(fd);
		return -1;
	}
	sun.sun_family = AF_UNIX;
	memcpy(sun.sun_path, path, strlen(path) + 1);

	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		log_msg(LOG_WARNING, "Failed to bind ctrl socket %s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	chmod(path, 0600);

	if (listen(fd, 4) < 0) {
		close(fd);
		unlink(path);
		return -1;
	}
	return fd;
}

static void handle_ctrl_client(daemon_ctx_t *ctx, int listen_fd)
{
	int cfd = accept(listen_fd, NULL, NULL);
	if (cfd < 0)
		return;

	struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
	setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	char req[256] = {0};
	ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
	char resp[256] = "ERR invalid request\n";

	if (n > 0) {
		while (n > 0 && (req[n - 1] == '\r' || req[n - 1] == '\n'))
			req[--n] = '\0';

		if (strncmp(req, "WAKE ", 5) == 0) {
			const char *id = req + 5;
			bool found = false;
			for (int i = 0; i < ctx->cfg.device_count; i++) {
				if (strcmp(ctx->cfg.devices[i].id, id) == 0) {
					found = true;
					char err[128] = {0};
					if (trigger_wake_device(ctx, &ctx->cfg.devices[i], "manual", err, sizeof(err)) == 0) {
						snprintf(resp, sizeof(resp), "OK %s\n", err[0] ? err : "sent");
					} else {
						snprintf(resp, sizeof(resp), "ERR %s\n", err);
					}
					break;
				}
			}
			if (!found)
				snprintf(resp, sizeof(resp), "ERR device not found\n");
		} else if (strncmp(req, "PROBE ", 6) == 0) {
			const char *id = req + 6;
			bool found = false;
			for (int i = 0; i < ctx->cfg.device_count; i++) {
				if (strcmp(ctx->cfg.devices[i].id, id) == 0) {
					found = true;
					run_device_probe(ctx, &ctx->cfg.devices[i], monotonic_ms());
					snprintf(resp, sizeof(resp), "OK %s\n",
					         dev_state_to_str(ctx->cfg.devices[i].state));
					break;
				}
			}
			if (!found)
				snprintf(resp, sizeof(resp), "ERR device not found\n");
		}
	}

	ssize_t ignored = send(cfd, resp, strlen(resp), MSG_NOSIGNAL);
	(void)ignored;
	close(cfd);
}

static int run_ctrl_command(const char *sock_path, const char *cmd)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	if (strlen(sock_path) >= sizeof(sun.sun_path)) {
		close(fd);
		return -1;
	}
	sun.sun_family = AF_UNIX;
	memcpy(sun.sun_path, sock_path, strlen(sock_path) + 1);

	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		close(fd);
		return -1;
	}

	char buf[256];
	int n = snprintf(buf, sizeof(buf), "%s\n", cmd);
	if (send(fd, buf, (size_t)n, MSG_NOSIGNAL) != n) {
		close(fd);
		return -1;
	}

	memset(buf, 0, sizeof(buf));
	ssize_t r = recv(fd, buf, sizeof(buf) - 1, 0);
	close(fd);
	if (r <= 0)
		return -1;

	fputs(buf, stdout);
	return (strncmp(buf, "OK", 2) == 0) ? 0 : 1;
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"bemfa-wol v%s - Lightweight Bemfa Cloud + Wake-on-LAN daemon\n"
		"Usage:\n"
		"  %s -c <config_file> [-f]\n"
		"  %s --wake -m <MAC> [-i <iface>] [-b <broadcast>] [-p <port>] [-r <repeat>] [--no-l2]\n"
		"  %s --ctrl-wake <device_id> [-s <ctrl_sock>]\n"
		"  %s --ctrl-probe <device_id> [-s <ctrl_sock>]\n",
		BEMFA_WOL_VERSION, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
	const char *config_path = NULL;
	const char *ctrl_sock = DEFAULT_CTRL_SOCK;
	const char *ctrl_wake_id = NULL;
	const char *ctrl_probe_id = NULL;

	bool wake_mode = false;
	const char *wake_mac = NULL;
	const char *wake_iface = "br-lan";
	const char *wake_bcast = "";
	int wake_port = DEFAULT_WOL_PORT;
	int wake_repeat = DEFAULT_WOL_REPEAT;
	bool wake_l2 = true;
	bool log_stderr = false;

	static const struct option long_opts[] = {
		{ "config",     required_argument, 0, 'c' },
		{ "foreground", no_argument,       0, 'f' },
		{ "wake",       no_argument,       0, 1001 },
		{ "no-l2",      no_argument,       0, 1002 },
		{ "ctrl-wake",  required_argument, 0, 1003 },
		{ "ctrl-probe", required_argument, 0, 1004 },
		{ "version",    no_argument,       0, 'V' },
		{ "help",       no_argument,       0, 'h' },
		{ 0, 0, 0, 0 }
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "c:fm:i:b:p:r:s:Vh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'c': config_path = optarg; break;
		case 'f': log_stderr = true; break;
		case 'm': wake_mac = optarg; break;
		case 'i': wake_iface = optarg; break;
		case 'b': wake_bcast = optarg; break;
		case 'p': wake_port = atoi(optarg); break;
		case 'r': wake_repeat = atoi(optarg); break;
		case 's': ctrl_sock = optarg; break;
		case 1001: wake_mode = true; break;
		case 1002: wake_l2 = false; break;
		case 1003: ctrl_wake_id = optarg; break;
		case 1004: ctrl_probe_id = optarg; break;
		case 'V':
			printf("bemfa-wol %s\n", BEMFA_WOL_VERSION);
			return 0;
		case 'h':
		default:
			print_usage(argv[0]);
			return (opt == 'h') ? 0 : 1;
		}
	}

	if (ctrl_wake_id) {
		char cmd[160];
		snprintf(cmd, sizeof(cmd), "WAKE %s", ctrl_wake_id);
		return run_ctrl_command(ctrl_sock, cmd);
	}
	if (ctrl_probe_id) {
		char cmd[160];
		snprintf(cmd, sizeof(cmd), "PROBE %s", ctrl_probe_id);
		return run_ctrl_command(ctrl_sock, cmd);
	}

	if (wake_mode) {
		log_init(true);
		uint8_t mac[6];
		if (!wake_mac || wol_parse_mac(wake_mac, mac) != 0) {
			fprintf(stderr, "Invalid MAC address: %s\n", wake_mac ? wake_mac : "(empty)");
			return 1;
		}
		char err[128] = {0};
		if (wol_send(mac, wake_iface, wake_bcast, wake_port, wake_repeat, wake_l2, err, sizeof(err)) != 0) {
			fprintf(stderr, "WOL failed: %s\n", err);
			return 1;
		}
		printf("OK sent WOL to %s\n", wake_mac);
		return 0;
	}

	if (!config_path) {
		print_usage(argv[0]);
		return 1;
	}

	log_init(log_stderr);
	setup_signals();

	daemon_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));

	if (config_load_file(config_path, &ctx.cfg) != 0)
		return 1;

	ctx.cfg.log_stderr = log_stderr;
	ctx.cli = bemfa_client_new(&ctx.cfg);
	if (!ctx.cli) {
		log_msg(LOG_ERR, "Out of memory");
		return 1;
	}

	int ctrl_fd = setup_ctrl_socket(ctx.cfg.ctrl_sock);

	bool cloud_needed = has_any_bemfa_topic(&ctx.cfg);
	ctx.cloud_state = cloud_needed ? CLOUD_DISCONNECTED : CLOUD_DISABLED;
	log_msg(LOG_INFO, "Starting bemfa-wol v%s (proto=%s, host=%s:%d, devices=%d, cloud=%s)",
	        BEMFA_WOL_VERSION, proto_to_str(ctx.cfg.proto), ctx.cfg.host, ctx.cfg.port,
	        ctx.cfg.device_count, cloud_needed ? "enabled" : "disabled");

	int64_t next_reconnect_ms = 0;
	int backoff_sec = 2;
	int64_t next_heartbeat_ms = 0;
	int64_t last_status_write_ms = 0;

	/* Trigger initial probes shortly after startup */
	int64_t boot_ms = monotonic_ms();
	for (int i = 0; i < ctx.cfg.device_count; i++)
		ctx.cfg.devices[i].next_probe_ms = boot_ms + 500;

	status_write_json(&ctx.cfg, ctx.cloud_state, 0, 0, "");

	while (g_running) {
		int64_t now_ms = monotonic_ms();

		/* 1. Manage Bemfa cloud connection */
		if (cloud_needed && !bemfa_client_is_connected(ctx.cli) && now_ms >= next_reconnect_ms) {
			ctx.cloud_state = CLOUD_CONNECTING;
			status_write_json(&ctx.cfg, ctx.cloud_state, ctx.connected_since,
			                  ctx.last_msg_ts, ctx.last_error);

			char err[160] = {0};
			if (bemfa_client_connect(ctx.cli, err, sizeof(err)) == 0 &&
			    bemfa_client_subscribe_all(ctx.cli, &ctx.cfg) == 0) {
				ctx.cloud_state = CLOUD_CONNECTED;
				ctx.connected_since = time(NULL);
				ctx.last_error[0] = '\0';
				backoff_sec = 2;
				next_heartbeat_ms = monotonic_ms() + (int64_t)ctx.cfg.heartbeat_interval * 1000LL;
				log_msg(LOG_INFO, "Connected to Bemfa cloud (%s:%d via %s)",
				        ctx.cfg.host, ctx.cfg.port, proto_to_str(ctx.cfg.proto));
				ctx.status_dirty = true;

				/* Sync any already-known device states after reconnect */
				for (int i = 0; i < ctx.cfg.device_count; i++) {
					wol_device_t *d = &ctx.cfg.devices[i];
					if (d->state == DEV_STATE_ONLINE)
						publish_device_status(&ctx, d, true, true);
					else if (d->state == DEV_STATE_OFFLINE)
						publish_device_status(&ctx, d, false, true);
				}
			} else {
				snprintf(ctx.last_error, sizeof(ctx.last_error), "%s",
				         err[0] ? err : "Subscribe failed");
				bemfa_client_disconnect(ctx.cli);
				ctx.cloud_state = CLOUD_DISCONNECTED;
				ctx.connected_since = 0;
				log_msg(LOG_WARNING, "Bemfa connection failed: %s (retrying in %ds)",
				        ctx.last_error, backoff_sec);
				next_reconnect_ms = monotonic_ms() + (int64_t)backoff_sec * 1000LL;
				backoff_sec = (backoff_sec < 60) ? backoff_sec * 2 : 60;
				ctx.status_dirty = true;
			}
		}

		/* 2. Heartbeat & silent-drop watchdog */
		if (bemfa_client_is_connected(ctx.cli)) {
			now_ms = monotonic_ms();
			int64_t rx_timeout_ms = (int64_t)(ctx.cfg.heartbeat_interval * 2 + 15) * 1000LL;
			if ((now_ms - bemfa_client_last_rx_ms(ctx.cli)) > rx_timeout_ms) {
				log_msg(LOG_WARNING, "Bemfa connection heartbeat timeout; reconnecting");
				snprintf(ctx.last_error, sizeof(ctx.last_error), "Heartbeat timeout");
				bemfa_client_disconnect(ctx.cli);
				ctx.cloud_state = CLOUD_DISCONNECTED;
				ctx.connected_since = 0;
				next_reconnect_ms = now_ms + 2000;
				ctx.status_dirty = true;
			} else if (now_ms >= next_heartbeat_ms) {
				if (bemfa_client_send_heartbeat(ctx.cli) < 0) {
					log_msg(LOG_WARNING, "Failed to send heartbeat; reconnecting");
					snprintf(ctx.last_error, sizeof(ctx.last_error), "Heartbeat write failed");
					bemfa_client_disconnect(ctx.cli);
					ctx.cloud_state = CLOUD_DISCONNECTED;
					ctx.connected_since = 0;
					next_reconnect_ms = now_ms + 2000;
					ctx.status_dirty = true;
				} else {
					next_heartbeat_ms = now_ms + (int64_t)ctx.cfg.heartbeat_interval * 1000LL;
				}
			}
		}

		/* 3. Periodic device presence probes */
		now_ms = monotonic_ms();
		for (int i = 0; i < ctx.cfg.device_count; i++) {
			wol_device_t *d = &ctx.cfg.devices[i];
			if (!d->enabled || !d->status_check || d->probe_mode == PROBE_NONE)
				continue;
			if (now_ms >= d->next_probe_ms) {
				run_device_probe(&ctx, d, now_ms);
				now_ms = monotonic_ms();
			}
		}

		/* 4. Flush status JSON periodically or on state change */
		now_ms = monotonic_ms();
		if (ctx.status_dirty || (now_ms - last_status_write_ms) >= 5000) {
			status_write_json(&ctx.cfg, ctx.cloud_state, ctx.connected_since,
			                  ctx.last_msg_ts, ctx.last_error);
			ctx.status_dirty = false;
			last_status_write_ms = now_ms;
		}

		/* 5. Drain any TLS-buffered bytes immediately */
		if (bemfa_client_has_pending_read(ctx.cli)) {
			if (bemfa_client_process_read(ctx.cli, on_bemfa_message, &ctx) < 0) {
				log_msg(LOG_WARNING, "Bemfa connection closed by peer; reconnecting");
				snprintf(ctx.last_error, sizeof(ctx.last_error), "Connection closed by peer");
				bemfa_client_disconnect(ctx.cli);
				ctx.cloud_state = CLOUD_DISCONNECTED;
				ctx.connected_since = 0;
				next_reconnect_ms = monotonic_ms() + 2000;
				ctx.status_dirty = true;
			}
			continue;
		}

		/* 6. Poll sockets with bounded timeout (1s) */
		struct pollfd pfds[2];
		int nfds = 0;
		int cloud_idx = -1, ctrl_idx = -1;

		int cfd = bemfa_client_fd(ctx.cli);
		if (cfd >= 0) {
			cloud_idx = nfds;
			pfds[nfds].fd = cfd;
			pfds[nfds].events = POLLIN;
			nfds++;
		}
		if (ctrl_fd >= 0) {
			ctrl_idx = nfds;
			pfds[nfds].fd = ctrl_fd;
			pfds[nfds].events = POLLIN;
			nfds++;
		}

		int pr = (nfds > 0) ? poll(pfds, (nfds_t)nfds, 1000) : (usleep(500000), 0);
		if (pr > 0) {
			if (cloud_idx >= 0 && (pfds[cloud_idx].revents & (POLLIN | POLLERR | POLLHUP))) {
				if (bemfa_client_process_read(ctx.cli, on_bemfa_message, &ctx) < 0) {
					log_msg(LOG_WARNING, "Bemfa connection lost; reconnecting");
					snprintf(ctx.last_error, sizeof(ctx.last_error), "Connection lost");
					bemfa_client_disconnect(ctx.cli);
					ctx.cloud_state = CLOUD_DISCONNECTED;
					ctx.connected_since = 0;
					next_reconnect_ms = monotonic_ms() + 2000;
					ctx.status_dirty = true;
				}
			}
			if (ctrl_idx >= 0 && (pfds[ctrl_idx].revents & POLLIN)) {
				handle_ctrl_client(&ctx, ctrl_fd);
			}
		}
	}

	log_msg(LOG_INFO, "Shutting down bemfa-wol");
	if (ctrl_fd >= 0) {
		close(ctrl_fd);
		unlink(ctx.cfg.ctrl_sock);
	}
	bemfa_client_free(ctx.cli);
	status_write_json(&ctx.cfg, CLOUD_DISCONNECTED, 0, ctx.last_msg_ts, "Stopped");
	return 0;
}
