#ifndef BEMFA_WOL_H
#define BEMFA_WOL_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#define BEMFA_WOL_VERSION        "1.0.0"
#define MAX_DEVICES              32
#define MAX_STR_LEN              128
#define MAX_CMD_LEN              512
#define MAX_PATH_LEN             256

#define DEFAULT_HOST             "bemfa.com"
#define DEFAULT_PORT_MQTT_TLS    9503
#define DEFAULT_PORT_MQTT        9501
#define DEFAULT_PORT_TCP         8344

#define DEFAULT_WOL_PORT         9
#define DEFAULT_WOL_REPEAT       3
#define DEFAULT_WOL_COOLDOWN     3
#define DEFAULT_PROBE_INTERVAL   30
#define DEFAULT_GRACE_PERIOD     180
#define DEFAULT_OFFLINE_MISSES   2
#define DEFAULT_KEEPALIVE        60
#define DEFAULT_HEARTBEAT_INTV   45

#define DEFAULT_STATUS_FILE      "/var/run/bemfa-wol/status.json"
#define DEFAULT_CTRL_SOCK        "/var/run/bemfa-wol/ctrl.sock"

typedef enum {
	PROTO_MQTT_TLS = 0,
	PROTO_MQTT     = 1,
	PROTO_TCP      = 2
} bemfa_proto_t;

typedef enum {
	PROBE_AUTO = 0,
	PROBE_ICMP = 1,
	PROBE_ARP  = 2,
	PROBE_TCP  = 3,
	PROBE_NONE = 4
} probe_mode_t;

typedef enum {
	DEV_STATE_UNKNOWN = 0,
	DEV_STATE_ONLINE  = 1,
	DEV_STATE_GRACE   = 2,
	DEV_STATE_OFFLINE = 3
} dev_state_t;

typedef enum {
	CLOUD_DISCONNECTED = 0,
	CLOUD_CONNECTING   = 1,
	CLOUD_CONNECTED    = 2,
	CLOUD_DISABLED     = 3
} cloud_state_t;

typedef struct {
	char id[MAX_STR_LEN];
	char name[MAX_STR_LEN];
	bool enabled;

	/* WOL parameters */
	char mac_str[32];
	uint8_t mac[6];
	bool mac_valid;
	char iface[32];
	char broadcast[64];
	int wol_port;
	int repeat;
	bool send_l2;
	int cooldown;

	/* Bemfa binding (topic may be empty for manual-only WOL devices) */
	char topic[MAX_STR_LEN];
	char wake_msg[64];
	char off_msg[64];
	char off_cmd[MAX_CMD_LEN];

	/* Presence detection & status sync */
	bool status_check;
	bool sync_status;
	char ip[64];
	char resolved_ip[64];
	probe_mode_t probe_mode;
	int probe_port;
	int probe_interval;
	int grace_period;
	int offline_threshold;

	/* Runtime state */
	dev_state_t state;
	int miss_count;
	int64_t next_probe_ms;
	int64_t grace_until_ms;
	int64_t last_wake_mono_ms;
	time_t last_wake_ts;
	time_t last_seen_ts;
	bool last_reported_valid;
	bool last_reported_online;
} wol_device_t;

typedef struct {
	bool enabled;
	bemfa_proto_t proto;
	char host[MAX_STR_LEN];
	int port;
	char uid[MAX_STR_LEN];
	bool tls_insecure;
	char ca_file[MAX_PATH_LEN];
	int keepalive;
	int heartbeat_interval;
	char status_file[MAX_PATH_LEN];
	char ctrl_sock[MAX_PATH_LEN];
	char dhcp_leases_file[MAX_PATH_LEN];
	char arp_file[MAX_PATH_LEN];
	bool log_stderr;

	wol_device_t devices[MAX_DEVICES];
	int device_count;
} app_config_t;

typedef struct bemfa_client bemfa_client_t;

typedef void (*bemfa_msg_cb_t)(const char *topic, const char *msg, void *userdata);

/* Time and logging helpers */
int64_t monotonic_ms(void);
void log_msg(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void log_init(bool use_stderr);

/* Config & status JSON */
void config_init_defaults(app_config_t *cfg);
int config_load_file(const char *path, app_config_t *cfg);
const char *proto_to_str(bemfa_proto_t p);
const char *dev_state_to_str(dev_state_t st);
const char *cloud_state_to_str(cloud_state_t st);
int status_write_json(const app_config_t *cfg, cloud_state_t cloud_state,
                      time_t connected_since, time_t last_msg_ts,
                      const char *last_error);

/* WOL engine */
int wol_parse_mac(const char *mac_str, uint8_t out[6]);
int wol_send(const uint8_t mac[6], const char *iface, const char *broadcast_ip,
             int port, int repeat, bool send_l2, char *errbuf, size_t errlen);

/* Presence probe engine */
bool probe_resolve_ip(const app_config_t *cfg, const uint8_t mac[6],
                      char *ip_out, size_t ip_len);
bool probe_device(const app_config_t *cfg, wol_device_t *dev);

/* Bemfa cloud protocol client */
bemfa_client_t *bemfa_client_new(const app_config_t *cfg);
void bemfa_client_free(bemfa_client_t *cli);
int bemfa_client_connect(bemfa_client_t *cli, char *errbuf, size_t errlen);
void bemfa_client_disconnect(bemfa_client_t *cli);
bool bemfa_client_is_connected(const bemfa_client_t *cli);
int bemfa_client_fd(const bemfa_client_t *cli);
bool bemfa_client_has_pending_read(const bemfa_client_t *cli);
int bemfa_client_subscribe_all(bemfa_client_t *cli, const app_config_t *cfg);
int bemfa_client_publish_up(bemfa_client_t *cli, const char *topic, const char *msg);
int bemfa_client_send_heartbeat(bemfa_client_t *cli);
int bemfa_client_process_read(bemfa_client_t *cli, bemfa_msg_cb_t cb, void *userdata);
int64_t bemfa_client_last_rx_ms(const bemfa_client_t *cli);

#endif /* BEMFA_WOL_H */
