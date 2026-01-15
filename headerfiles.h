#define _GNU_SOURCE
#include <sys/select.h>
#include <termios.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <time.h>
#include <signal.h>
#include <stdlib.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#include <linux/if_ether.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#define MAX_PACKETS 10000
#define HTTP 5
#define HTTPS 4
#define DNS 3
#define ARP 2
#define TCP 1
#define UDP 0

typedef unsigned char u_char;
typedef struct
{
    long packet_id;
} sniffer_data_t; // to store sniffer data we pass in the callback function

typedef struct
{
    struct pcap_pkthdr header;
    u_char *packet_data;
} stored_packet; // to store packets

// function def for list_all
pcap_if_t *list_all_network_devices();
void sniff_all_callback(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet);
void print_hex_bytes(const u_char *to_be_printed, int n);
void sigint_handler(int signum);
char *mac_to_string(const u_char *mac);

uint16_t l4_tcp_handler(const u_char *packet, int header_length, char **des_port_name,
                        uint16_t *des_port);
uint16_t l4_udp_handler(const u_char *packet, int header_length, char **des_port_name,
                        uint16_t *des_port);
char *tcp_flags_to_string(uint8_t flags);
void l7_handler(const u_char *packet, int payload_length, int header_offset, char *des_port_name,
                uint16_t des_port);
void l7_handler_complete(const u_char *packet, int payload_length, int header_offset, char *des_port_name,
                         uint16_t des_port);
void inspect_handler();
void print_packet_summary(int id, stored_packet *packet);
void print_full_frame_dump(const u_char *packet, int len);
