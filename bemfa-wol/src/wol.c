#define _GNU_SOURCE
#include "bemfa_wol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#define WOL_MAGIC_LEN 102
#define ETH_P_WOL     0x0842

static int hex_val(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

int wol_parse_mac(const char *mac_str, uint8_t out[6])
{
	if (!mac_str || strlen(mac_str) != 17)
		return -1;

	char sep = mac_str[2];
	if (sep != ':' && sep != '-')
		return -1;

	for (int i = 0; i < 6; i++) {
		int hi = hex_val(mac_str[i * 3]);
		int lo = hex_val(mac_str[i * 3 + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		if (i < 5 && mac_str[i * 3 + 2] != sep)
			return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static void build_magic_packet(const uint8_t mac[6], uint8_t pkt[WOL_MAGIC_LEN])
{
	memset(pkt, 0xFF, 6);
	for (int i = 0; i < 16; i++)
		memcpy(pkt + 6 + i * 6, mac, 6);
}

static int get_iface_broadcast(const char *iface, struct in_addr *out)
{
	if (!iface || !iface[0])
		return -1;

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);

	int rc = ioctl(fd, SIOCGIFBRDADDR, &ifr);
	close(fd);
	if (rc < 0)
		return -1;

	struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_broadaddr;
	if (sin->sin_addr.s_addr == 0)
		return -1;

	*out = sin->sin_addr;
	return 0;
}

static int send_wol_l3(const uint8_t pkt[WOL_MAGIC_LEN], const char *iface,
                       const char *broadcast_ip, int port, int repeat,
                       char *errbuf, size_t errlen)
{
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (fd < 0) {
		snprintf(errbuf, errlen, "UDP socket failed: %s", strerror(errno));
		return -1;
	}

	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));

	if (iface && iface[0]) {
		/* Best-effort device binding; non-fatal without CAP_NET_RAW */
		if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface) + 1) < 0) {
			if (errno != EPERM && errno != EACCES)
				log_msg(LOG_WARNING, "SO_BINDTODEVICE(%s) failed: %s", iface, strerror(errno));
		}
	}

	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons((uint16_t)(port > 0 && port <= 65535 ? port : DEFAULT_WOL_PORT));

	if (broadcast_ip && broadcast_ip[0]) {
		if (inet_pton(AF_INET, broadcast_ip, &dst.sin_addr) != 1) {
			snprintf(errbuf, errlen, "Invalid broadcast IP: %s", broadcast_ip);
			close(fd);
			return -1;
		}
	} else if (get_iface_broadcast(iface, &dst.sin_addr) != 0) {
		dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
	}

	int sent = 0;
	for (int i = 0; i < repeat; i++) {
		ssize_t n = sendto(fd, pkt, WOL_MAGIC_LEN, 0,
		                   (struct sockaddr *)&dst, sizeof(dst));
		if (n == WOL_MAGIC_LEN) {
			sent++;
		} else {
			snprintf(errbuf, errlen, "UDP sendto failed: %s", strerror(errno));
		}
		if (i + 1 < repeat)
			usleep(50000);
	}

	close(fd);
	return sent > 0 ? 0 : -1;
}

static int send_wol_l2(const uint8_t pkt[WOL_MAGIC_LEN], const char *iface, int repeat)
{
	if (!iface || !iface[0])
		return -1;

	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_WOL));
	if (fd < 0)
		return -1;

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);

	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
		close(fd);
		return -1;
	}
	int ifindex = ifr.ifr_ifindex;

	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		close(fd);
		return -1;
	}

	uint8_t frame[14 + WOL_MAGIC_LEN];
	memset(frame, 0xFF, 6); /* Ethernet broadcast destination */
	memcpy(frame + 6, ifr.ifr_hwaddr.sa_data, 6);
	frame[12] = (uint8_t)(ETH_P_WOL >> 8);
	frame[13] = (uint8_t)(ETH_P_WOL & 0xFF);
	memcpy(frame + 14, pkt, WOL_MAGIC_LEN);

	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_WOL);
	sll.sll_ifindex = ifindex;
	sll.sll_halen = ETH_ALEN;
	memset(sll.sll_addr, 0xFF, ETH_ALEN);

	int sent = 0;
	for (int i = 0; i < repeat; i++) {
		ssize_t n = sendto(fd, frame, sizeof(frame), 0,
		                   (struct sockaddr *)&sll, sizeof(sll));
		if (n == (ssize_t)sizeof(frame))
			sent++;
		if (i + 1 < repeat)
			usleep(50000);
	}

	close(fd);
	return sent > 0 ? 0 : -1;
}

int wol_send(const uint8_t mac[6], const char *iface, const char *broadcast_ip,
             int port, int repeat, bool send_l2, char *errbuf, size_t errlen)
{
	uint8_t pkt[WOL_MAGIC_LEN];
	build_magic_packet(mac, pkt);

	if (repeat < 1) repeat = 1;
	if (repeat > 10) repeat = 10;

	if (errbuf && errlen > 0)
		errbuf[0] = '\0';

	int l3_rc = send_wol_l3(pkt, iface, broadcast_ip, port, repeat, errbuf, errlen);
	int l2_rc = -1;

	if (send_l2 && iface && iface[0])
		l2_rc = send_wol_l2(pkt, iface, repeat);

	if (l3_rc == 0 || l2_rc == 0)
		return 0;

	if (errbuf && errlen > 0 && !errbuf[0])
		snprintf(errbuf, errlen, "Failed to send WOL packet");
	return -1;
}
