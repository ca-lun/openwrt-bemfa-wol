#define _GNU_SOURCE
#include "bemfa_wol.h"

#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

static char *trim_whitespace(char *s)
{
	while (*s && isspace((unsigned char)*s)) s++;
	size_t len = strlen(s);
	while (len > 0 && isspace((unsigned char)s[len - 1])) {
		s[len - 1] = '\0';
		len--;
	}
	return s;
}

static bool parse_bool(const char *v)
{
	return (strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0);
}

static bemfa_proto_t parse_proto(const char *v)
{
	if (strcasecmp(v, "mqtt") == 0 || strcasecmp(v, "mqtt_plain") == 0)
		return PROTO_MQTT;
	if (strcasecmp(v, "tcp") == 0)
		return PROTO_TCP;
	return PROTO_MQTT_TLS;
}

static probe_mode_t parse_probe_mode(const char *v)
{
	if (strcasecmp(v, "icmp") == 0) return PROBE_ICMP;
	if (strcasecmp(v, "arp") == 0)  return PROBE_ARP;
	if (strcasecmp(v, "tcp") == 0)  return PROBE_TCP;
	if (strcasecmp(v, "none") == 0) return PROBE_NONE;
	return PROBE_AUTO;
}

const char *proto_to_str(bemfa_proto_t p)
{
	switch (p) {
	case PROTO_MQTT_TLS: return "mqtt_tls";
	case PROTO_MQTT:     return "mqtt";
	case PROTO_TCP:      return "tcp";
	default:             return "mqtt_tls";
	}
}

const char *dev_state_to_str(dev_state_t st)
{
	switch (st) {
	case DEV_STATE_ONLINE:  return "online";
	case DEV_STATE_GRACE:   return "waking";
	case DEV_STATE_OFFLINE: return "offline";
	default:                return "unknown";
	}
}

const char *cloud_state_to_str(cloud_state_t st)
{
	switch (st) {
	case CLOUD_CONNECTED:    return "connected";
	case CLOUD_CONNECTING:   return "connecting";
	case CLOUD_DISABLED:     return "disabled";
	default:                 return "disconnected";
	}
}

static void init_device_defaults(wol_device_t *d, const char *id)
{
	memset(d, 0, sizeof(*d));
	const char *safe_id = id ? id : "dev";
	snprintf(d->id, sizeof(d->id), "%s", safe_id);
	snprintf(d->name, sizeof(d->name), "%s", safe_id);
	d->enabled = true;
	snprintf(d->iface, sizeof(d->iface), "br-lan");
	d->wol_port = DEFAULT_WOL_PORT;
	d->repeat = DEFAULT_WOL_REPEAT;
	d->send_l2 = true;
	d->cooldown = DEFAULT_WOL_COOLDOWN;
	snprintf(d->wake_msg, sizeof(d->wake_msg), "on");
	snprintf(d->off_msg, sizeof(d->off_msg), "off");
	d->status_check = true;
	d->sync_status = true;
	d->probe_mode = PROBE_AUTO;
	d->probe_port = 445;
	d->probe_interval = DEFAULT_PROBE_INTERVAL;
	d->grace_period = DEFAULT_GRACE_PERIOD;
	d->offline_threshold = DEFAULT_OFFLINE_MISSES;
	d->state = DEV_STATE_UNKNOWN;
}

void config_init_defaults(app_config_t *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->enabled = true;
	cfg->proto = PROTO_MQTT_TLS;
	snprintf(cfg->host, sizeof(cfg->host), "%s", DEFAULT_HOST);
	cfg->port = 0; /* auto-select by protocol if 0 */
	cfg->tls_insecure = false;
	cfg->keepalive = DEFAULT_KEEPALIVE;
	cfg->heartbeat_interval = DEFAULT_HEARTBEAT_INTV;
	snprintf(cfg->status_file, sizeof(cfg->status_file), "%s", DEFAULT_STATUS_FILE);
	snprintf(cfg->ctrl_sock, sizeof(cfg->ctrl_sock), "%s", DEFAULT_CTRL_SOCK);
	snprintf(cfg->dhcp_leases_file, sizeof(cfg->dhcp_leases_file), "/tmp/dhcp.leases");
	snprintf(cfg->arp_file, sizeof(cfg->arp_file), "/proc/net/arp");
}

int config_load_file(const char *path, app_config_t *cfg)
{
	config_init_defaults(cfg);

	FILE *fp = fopen(path, "r");
	if (!fp) {
		log_msg(LOG_ERR, "Cannot open config file %s: %s", path, strerror(errno));
		return -1;
	}

	char line[1024];
	wol_device_t *cur_dev = NULL;
	bool in_global = true;

	while (fgets(line, sizeof(line), fp)) {
		char *s = trim_whitespace(line);
		if (!s[0] || s[0] == '#' || s[0] == ';')
			continue;

		if (s[0] == '[') {
			char *end = strchr(s, ']');
			if (!end)
				continue;
			*end = '\0';
			char *sec = trim_whitespace(s + 1);
			if (strcasecmp(sec, "global") == 0) {
				in_global = true;
				cur_dev = NULL;
			} else if (strncasecmp(sec, "device:", 7) == 0) {
				in_global = false;
				if (cfg->device_count < MAX_DEVICES) {
					cur_dev = &cfg->devices[cfg->device_count++];
					init_device_defaults(cur_dev, sec + 7);
				} else {
					cur_dev = NULL;
					log_msg(LOG_WARNING, "Max devices (%d) reached, skipping %s", MAX_DEVICES, sec);
				}
			}
			continue;
		}

		char *eq = strchr(s, '=');
		if (!eq)
			continue;
		*eq = '\0';
		char *key = trim_whitespace(s);
		char *val = trim_whitespace(eq + 1);

		if (in_global) {
			if (strcmp(key, "enabled") == 0) cfg->enabled = parse_bool(val);
			else if (strcmp(key, "protocol") == 0) cfg->proto = parse_proto(val);
			else if (strcmp(key, "host") == 0 && val[0]) snprintf(cfg->host, sizeof(cfg->host), "%s", val);
			else if (strcmp(key, "port") == 0) cfg->port = atoi(val);
			else if (strcmp(key, "uid") == 0) snprintf(cfg->uid, sizeof(cfg->uid), "%s", val);
			else if (strcmp(key, "tls_insecure") == 0) cfg->tls_insecure = parse_bool(val);
			else if (strcmp(key, "ca_file") == 0) snprintf(cfg->ca_file, sizeof(cfg->ca_file), "%s", val);
			else if (strcmp(key, "keepalive") == 0) cfg->keepalive = atoi(val);
			else if (strcmp(key, "heartbeat_interval") == 0) cfg->heartbeat_interval = atoi(val);
			else if (strcmp(key, "status_file") == 0 && val[0]) snprintf(cfg->status_file, sizeof(cfg->status_file), "%s", val);
			else if (strcmp(key, "ctrl_sock") == 0 && val[0]) snprintf(cfg->ctrl_sock, sizeof(cfg->ctrl_sock), "%s", val);
			else if (strcmp(key, "dhcp_leases_file") == 0 && val[0]) snprintf(cfg->dhcp_leases_file, sizeof(cfg->dhcp_leases_file), "%s", val);
			else if (strcmp(key, "arp_file") == 0 && val[0]) snprintf(cfg->arp_file, sizeof(cfg->arp_file), "%s", val);
		} else if (cur_dev) {
			if (strcmp(key, "name") == 0 && val[0]) snprintf(cur_dev->name, sizeof(cur_dev->name), "%s", val);
			else if (strcmp(key, "enabled") == 0) cur_dev->enabled = parse_bool(val);
			else if (strcmp(key, "mac") == 0) {
				snprintf(cur_dev->mac_str, sizeof(cur_dev->mac_str), "%s", val);
				cur_dev->mac_valid = (wol_parse_mac(val, cur_dev->mac) == 0);
			}
			else if (strcmp(key, "iface") == 0) snprintf(cur_dev->iface, sizeof(cur_dev->iface), "%s", val);
			else if (strcmp(key, "broadcast") == 0) snprintf(cur_dev->broadcast, sizeof(cur_dev->broadcast), "%s", val);
			else if (strcmp(key, "wol_port") == 0) cur_dev->wol_port = atoi(val);
			else if (strcmp(key, "repeat") == 0) cur_dev->repeat = atoi(val);
			else if (strcmp(key, "send_l2") == 0) cur_dev->send_l2 = parse_bool(val);
			else if (strcmp(key, "cooldown") == 0) cur_dev->cooldown = atoi(val);
			else if (strcmp(key, "topic") == 0) snprintf(cur_dev->topic, sizeof(cur_dev->topic), "%s", val);
			else if (strcmp(key, "wake_msg") == 0 && val[0]) snprintf(cur_dev->wake_msg, sizeof(cur_dev->wake_msg), "%s", val);
			else if (strcmp(key, "off_msg") == 0 && val[0]) snprintf(cur_dev->off_msg, sizeof(cur_dev->off_msg), "%s", val);
			else if (strcmp(key, "off_cmd") == 0) snprintf(cur_dev->off_cmd, sizeof(cur_dev->off_cmd), "%s", val);
			else if (strcmp(key, "status_check") == 0) cur_dev->status_check = parse_bool(val);
			else if (strcmp(key, "sync_status") == 0) cur_dev->sync_status = parse_bool(val);
			else if (strcmp(key, "ip") == 0) snprintf(cur_dev->ip, sizeof(cur_dev->ip), "%s", val);
			else if (strcmp(key, "probe_mode") == 0) cur_dev->probe_mode = parse_probe_mode(val);
			else if (strcmp(key, "probe_port") == 0) cur_dev->probe_port = atoi(val);
			else if (strcmp(key, "probe_interval") == 0) cur_dev->probe_interval = atoi(val);
			else if (strcmp(key, "grace_period") == 0) cur_dev->grace_period = atoi(val);
			else if (strcmp(key, "offline_threshold") == 0) cur_dev->offline_threshold = atoi(val);
		}
	}

	fclose(fp);

	if (cfg->port <= 0 || cfg->port > 65535) {
		switch (cfg->proto) {
		case PROTO_MQTT_TLS: cfg->port = DEFAULT_PORT_MQTT_TLS; break;
		case PROTO_MQTT:     cfg->port = DEFAULT_PORT_MQTT;     break;
		case PROTO_TCP:      cfg->port = DEFAULT_PORT_TCP;      break;
		}
	}
	if (cfg->keepalive < 15) cfg->keepalive = DEFAULT_KEEPALIVE;
	if (cfg->heartbeat_interval < 5) cfg->heartbeat_interval = DEFAULT_HEARTBEAT_INTV;

	for (int i = 0; i < cfg->device_count; i++) {
		wol_device_t *d = &cfg->devices[i];
		if (d->wol_port <= 0 || d->wol_port > 65535) d->wol_port = DEFAULT_WOL_PORT;
		if (d->repeat < 1 || d->repeat > 10) d->repeat = DEFAULT_WOL_REPEAT;
		if (d->cooldown < 0) d->cooldown = DEFAULT_WOL_COOLDOWN;
		if (d->probe_interval < 1) d->probe_interval = DEFAULT_PROBE_INTERVAL;
		if (d->grace_period < 0) d->grace_period = DEFAULT_GRACE_PERIOD;
		if (d->offline_threshold < 1) d->offline_threshold = DEFAULT_OFFLINE_MISSES;
	}

	return 0;
}

static void json_write_escaped(FILE *fp, const char *s)
{
	fputc('"', fp);
	if (s) {
		for (; *s; s++) {
			unsigned char c = (unsigned char)*s;
			switch (c) {
			case '"':  fputs("\\\"", fp); break;
			case '\\': fputs("\\\\", fp); break;
			case '\b': fputs("\\b", fp);  break;
			case '\f': fputs("\\f", fp);  break;
			case '\n': fputs("\\n", fp);  break;
			case '\r': fputs("\\r", fp);  break;
			case '\t': fputs("\\t", fp);  break;
			default:
				if (c < 0x20)
					fprintf(fp, "\\u%04x", c);
				else
					fputc(c, fp);
				break;
			}
		}
	}
	fputc('"', fp);
}

int status_write_json(const app_config_t *cfg, cloud_state_t cloud_state,
                      time_t connected_since, time_t last_msg_ts,
                      const char *last_error)
{
	if (!cfg->status_file[0])
		return 0;

	char dir_buf[MAX_PATH_LEN];
	snprintf(dir_buf, sizeof(dir_buf), "%s", cfg->status_file);
	char *dir = dirname(dir_buf);
	mkdir(dir, 0755);

	char tmp_path[MAX_PATH_LEN + 16];
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", cfg->status_file);

	FILE *fp = fopen(tmp_path, "w");
	if (!fp)
		return -1;

	int64_t now_ms = monotonic_ms();

	fprintf(fp, "{\n");
	fprintf(fp, "  \"version\": "); json_write_escaped(fp, BEMFA_WOL_VERSION); fprintf(fp, ",\n");
	fprintf(fp, "  \"pid\": %d,\n", (int)getpid());
	fprintf(fp, "  \"protocol\": "); json_write_escaped(fp, proto_to_str(cfg->proto)); fprintf(fp, ",\n");
	fprintf(fp, "  \"host\": "); json_write_escaped(fp, cfg->host); fprintf(fp, ",\n");
	fprintf(fp, "  \"port\": %d,\n", cfg->port);
	fprintf(fp, "  \"cloud_state\": "); json_write_escaped(fp, cloud_state_to_str(cloud_state)); fprintf(fp, ",\n");
	fprintf(fp, "  \"connected_since\": %lld,\n", (long long)connected_since);
	fprintf(fp, "  \"last_msg_ts\": %lld,\n", (long long)last_msg_ts);
	fprintf(fp, "  \"last_error\": "); json_write_escaped(fp, last_error ? last_error : ""); fprintf(fp, ",\n");
	fprintf(fp, "  \"updated_at\": %lld,\n", (long long)time(NULL));
	fprintf(fp, "  \"devices\": [\n");

	for (int i = 0; i < cfg->device_count; i++) {
		const wol_device_t *d = &cfg->devices[i];
		int64_t grace_rem = 0;
		if (d->state == DEV_STATE_GRACE && d->grace_until_ms > now_ms)
			grace_rem = (d->grace_until_ms - now_ms + 999) / 1000;

		fprintf(fp, "    {\n");
		fprintf(fp, "      \"id\": "); json_write_escaped(fp, d->id); fprintf(fp, ",\n");
		fprintf(fp, "      \"name\": "); json_write_escaped(fp, d->name); fprintf(fp, ",\n");
		fprintf(fp, "      \"enabled\": %s,\n", d->enabled ? "true" : "false");
		fprintf(fp, "      \"mac\": "); json_write_escaped(fp, d->mac_str); fprintf(fp, ",\n");
		fprintf(fp, "      \"ip\": "); json_write_escaped(fp, d->ip[0] ? d->ip : d->resolved_ip); fprintf(fp, ",\n");
		fprintf(fp, "      \"topic\": "); json_write_escaped(fp, d->topic); fprintf(fp, ",\n");
		fprintf(fp, "      \"state\": "); json_write_escaped(fp, dev_state_to_str(d->state)); fprintf(fp, ",\n");
		fprintf(fp, "      \"grace_remaining\": %lld,\n", (long long)grace_rem);
		fprintf(fp, "      \"last_wake_ts\": %lld,\n", (long long)d->last_wake_ts);
		fprintf(fp, "      \"last_seen_ts\": %lld\n", (long long)d->last_seen_ts);
		fprintf(fp, "    }%s\n", (i + 1 < cfg->device_count) ? "," : "");
	}

	fprintf(fp, "  ]\n}\n");
	fclose(fp);
	chmod(tmp_path, 0644);

	if (rename(tmp_path, cfg->status_file) < 0) {
		unlink(tmp_path);
		return -1;
	}
	return 0;
}
