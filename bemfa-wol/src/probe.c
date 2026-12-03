#define _GNU_SOURCE
#include "bemfa_wol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#define PROBE_TIMEOUT_MS 300

static uint16_t icmp_checksum(const void *data, size_t len)
{
	const uint16_t *p = (const uint16_t *)data;
	uint32_t sum = 0;

	while (len > 1) {
		sum += *p++;
		len -= 2;
	}
	if (len == 1)
		sum += *(const uint8_t *)p;

	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);

	return (uint16_t)(~sum);
}

static bool probe_icmp(const char *ip_str)
{
	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	if (inet_pton(AF_INET, ip_str, &dst.sin_addr) != 1)
		return false;

	bool is_raw = true;
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (fd < 0) {
		is_raw = false;
		fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
		if (fd < 0)
			return false;
	}

	static uint16_t seq_counter = 1;
	uint16_t ident = (uint16_t)(getpid() & 0xFFFF);
	uint16_t seq = seq_counter++;

	struct {
		struct icmphdr hdr;
		uint8_t payload[16];
	} req;

	memset(&req, 0, sizeof(req));
	req.hdr.type = ICMP_ECHO;
	req.hdr.code = 0;
	req.hdr.un.echo.id = htons(ident);
	req.hdr.un.echo.sequence = htons(seq);
	memcpy(req.payload, "bemfa-wol-probe", 15);
	req.hdr.checksum = icmp_checksum(&req, sizeof(req));

	if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		close(fd);
		return false;
	}

	int64_t deadline = monotonic_ms() + PROBE_TIMEOUT_MS;
	uint8_t buf[512];

	while (true) {
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0)
			break;

		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, (int)rem);
		if (pr <= 0)
			break;

		struct sockaddr_in from;
		socklen_t fromlen = sizeof(from);
		ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
		if (n <= 0)
			continue;

		if (from.sin_addr.s_addr != dst.sin_addr.s_addr)
			continue;

		const uint8_t *icmp_ptr = buf;
		ssize_t icmp_len = n;
		if (is_raw) {
			if (n < (ssize_t)sizeof(struct iphdr))
				continue;
			const struct iphdr *iph = (const struct iphdr *)buf;
			int ihl = iph->ihl * 4;
			if (ihl < 20 || n < ihl + (ssize_t)sizeof(struct icmphdr))
				continue;
			icmp_ptr = buf + ihl;
			icmp_len = n - ihl;
		}

		if (icmp_len < (ssize_t)sizeof(struct icmphdr))
			continue;

		const struct icmphdr *rep = (const struct icmphdr *)icmp_ptr;
		if (rep->type == ICMP_ECHOREPLY && ntohs(rep->un.echo.sequence) == seq) {
			if (!is_raw || ntohs(rep->un.echo.id) == ident) {
				close(fd);
				return true;
			}
		}
	}

	close(fd);
	return false;
}

struct arp_eth_frame {
	uint8_t dst_mac[6];
	uint8_t src_mac[6];
	uint16_t eth_type;
	uint16_t htype;
	uint16_t ptype;
	uint8_t hlen;
	uint8_t plen;
	uint16_t oper;
	uint8_t sha[6];
	uint8_t spa[4];
	uint8_t tha[6];
	uint8_t tpa[4];
} __attribute__((packed));

static bool probe_arp(const char *iface, const char *ip_str, const uint8_t *expect_mac)
{
	if (!iface || !iface[0] || !ip_str || !ip_str[0])
		return false;

	struct in_addr target_ip;
	if (inet_pton(AF_INET, ip_str, &target_ip) != 1)
		return false;

	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
	if (fd < 0)
		return false;

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);

	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
		close(fd);
		return false;
	}
	int ifindex = ifr.ifr_ifindex;

	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		close(fd);
		return false;
	}
	uint8_t src_mac[6];
	memcpy(src_mac, ifr.ifr_hwaddr.sa_data, 6);

	if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
		close(fd);
		return false;
	}
	struct in_addr src_ip = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;

	struct sockaddr_ll bind_addr;
	memset(&bind_addr, 0, sizeof(bind_addr));
	bind_addr.sll_family = AF_PACKET;
	bind_addr.sll_protocol = htons(ETH_P_ARP);
	bind_addr.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
		close(fd);
		return false;
	}

	struct arp_eth_frame req;
	memset(&req, 0, sizeof(req));
	memset(req.dst_mac, 0xFF, 6);
	memcpy(req.src_mac, src_mac, 6);
	req.eth_type = htons(ETH_P_ARP);
	req.htype = htons(ARPHRD_ETHER);
	req.ptype = htons(ETH_P_IP);
	req.hlen = 6;
	req.plen = 4;
	req.oper = htons(ARPOP_REQUEST);
	memcpy(req.sha, src_mac, 6);
	memcpy(req.spa, &src_ip.s_addr, 4);
	memcpy(req.tpa, &target_ip.s_addr, 4);

	struct sockaddr_ll dst_addr;
	memset(&dst_addr, 0, sizeof(dst_addr));
	dst_addr.sll_family = AF_PACKET;
	dst_addr.sll_protocol = htons(ETH_P_ARP);
	dst_addr.sll_ifindex = ifindex;
	dst_addr.sll_halen = 6;
	memset(dst_addr.sll_addr, 0xFF, 6);

	if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&dst_addr, sizeof(dst_addr)) < 0) {
		close(fd);
		return false;
	}

	int64_t deadline = monotonic_ms() + PROBE_TIMEOUT_MS;
	uint8_t buf[128];

	while (true) {
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0)
			break;

		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, (int)rem);
		if (pr <= 0)
			break;

		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < (ssize_t)sizeof(struct arp_eth_frame))
			continue;

		const struct arp_eth_frame *rep = (const struct arp_eth_frame *)buf;
		if (ntohs(rep->eth_type) != ETH_P_ARP || ntohs(rep->oper) != ARPOP_REPLY)
			continue;

		if (memcmp(rep->spa, &target_ip.s_addr, 4) != 0)
			continue;

		if (expect_mac && memcmp(rep->sha, expect_mac, 6) != 0)
			continue;

		close(fd);
		return true;
	}

	close(fd);
	return false;
}

static bool probe_tcp(const char *ip_str, int port)
{
	if (!ip_str || !ip_str[0] || port <= 0 || port > 65535)
		return false;

	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, ip_str, &dst.sin_addr) != 1)
		return false;

	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return false;

	int flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);

	int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
	if (rc == 0) {
		close(fd);
		return true;
	}
	if (errno != EINPROGRESS) {
		/* ECONNREFUSED on non-blocking immediate loopback means host responded with RST */
		bool up = (errno == ECONNREFUSED);
		close(fd);
		return up;
	}

	struct pollfd pfd = { .fd = fd, .events = POLLOUT };
	int pr = poll(&pfd, 1, PROBE_TIMEOUT_MS);
	if (pr <= 0) {
		close(fd);
		return false;
	}

	int so_err = 0;
	socklen_t len = sizeof(so_err);
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0) {
		close(fd);
		return false;
	}

	close(fd);
	/* Either port is open (0) or host kernel actively replied TCP RST (ECONNREFUSED) */
	return (so_err == 0 || so_err == ECONNREFUSED);
}

bool probe_resolve_ip(const app_config_t *cfg, const uint8_t mac[6],
                      char *ip_out, size_t ip_len)
{
	if (!ip_out || ip_len < 16)
		return false;

	ip_out[0] = '\0';

	/* 1. Try DHCP leases file: <expiry> <mac> <ip> <host> <clientid> */
	const char *leases_path = cfg->dhcp_leases_file[0] ? cfg->dhcp_leases_file : "/tmp/dhcp.leases";
	FILE *fp = fopen(leases_path, "r");
	if (fp) {
		char line[512];
		while (fgets(line, sizeof(line), fp)) {
			unsigned long expiry = 0;
			char mac_s[32] = {0}, ip_s[64] = {0};
			if (sscanf(line, "%lu %31s %63s", &expiry, mac_s, ip_s) == 3) {
				uint8_t parsed[6];
				if (wol_parse_mac(mac_s, parsed) == 0 && memcmp(parsed, mac, 6) == 0) {
					snprintf(ip_out, ip_len, "%s", ip_s);
					fclose(fp);
					return true;
				}
			}
		}
		fclose(fp);
	}

	/* 2. Fallback to /proc/net/arp: IP HWType Flags HWAddr Mask Device */
	const char *arp_path = cfg->arp_file[0] ? cfg->arp_file : "/proc/net/arp";
	fp = fopen(arp_path, "r");
	if (fp) {
		char line[512];
		if (fgets(line, sizeof(line), fp)) { /* skip header */
			while (fgets(line, sizeof(line), fp)) {
				char ip_s[64] = {0}, hwtype[32] = {0}, flags[32] = {0}, mac_s[32] = {0};
				if (sscanf(line, "%63s %31s %31s %31s", ip_s, hwtype, flags, mac_s) == 4) {
					uint8_t parsed[6];
					if (wol_parse_mac(mac_s, parsed) == 0 && memcmp(parsed, mac, 6) == 0) {
						snprintf(ip_out, ip_len, "%s", ip_s);
						fclose(fp);
						return true;
					}
				}
			}
		}
		fclose(fp);
	}

	return false;
}

bool probe_device(const app_config_t *cfg, wol_device_t *dev)
{
	if (!dev->status_check || dev->probe_mode == PROBE_NONE)
		return false;

	const char *target_ip = dev->ip;
	if (!target_ip[0]) {
		if (dev->mac_valid && probe_resolve_ip(cfg, dev->mac, dev->resolved_ip, sizeof(dev->resolved_ip)))
			target_ip = dev->resolved_ip;
		else if (dev->resolved_ip[0])
			target_ip = dev->resolved_ip;
		else
			return false;
	} else {
		snprintf(dev->resolved_ip, sizeof(dev->resolved_ip), "%s", dev->ip);
	}

	switch (dev->probe_mode) {
	case PROBE_ICMP:
		return probe_icmp(target_ip);
	case PROBE_ARP:
		return probe_arp(dev->iface[0] ? dev->iface : "br-lan", target_ip,
		                 dev->mac_valid ? dev->mac : NULL);
	case PROBE_TCP:
		return probe_tcp(target_ip, dev->probe_port > 0 ? dev->probe_port : 445);
	case PROBE_AUTO:
	default:
		if (probe_icmp(target_ip))
			return true;
		return probe_arp(dev->iface[0] ? dev->iface : "br-lan", target_ip,
		                 dev->mac_valid ? dev->mac : NULL);
	}
}
