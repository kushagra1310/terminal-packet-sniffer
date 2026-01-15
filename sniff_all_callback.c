#define _GNU_SOURCE
#include "headerfiles.h"

extern int filter_flag;
extern int filter_choice;
extern int packet_count;
extern int inspection_mode;
extern stored_packet packet_storage[MAX_PACKETS];
// ############## LLM Generated Code Starts ##############
char *tcp_flags_to_string(uint8_t flags)
{
    static char buffer[50];
    buffer[0] = '\0'; // Start with an empty string

    // Check each flag using a bitwise AND and append to the string if set
    if (flags & TH_SYN)
        strcat(buffer, "[SYN] ");
    if (flags & TH_ACK)
        strcat(buffer, "[ACK] ");
    if (flags & TH_FIN)
        strcat(buffer, "[FIN] ");
    if (flags & TH_RST)
        strcat(buffer, "[RST] ");
    if (flags & TH_PUSH)
        strcat(buffer, "[PSH] ");
    if (flags & TH_URG)
        strcat(buffer, "[URG] ");

    // If no flags were set, provide a default string for clarity
    if (buffer[0] == '\0')
    {
        strcpy(buffer, "[None]");
    }

    return buffer;
}
// ############## LLM Generated Code Ends ##############
void print_hex_bytes(const u_char *to_be_printed, int n)
{
    printf("First %d bytes in raw hexadecimal format: ", n);
    for (int i = 0; i < n; i++)
    {
        printf("%02x ", to_be_printed[i]);
    }
    printf("\n");
}
void l7_handler(const u_char *packet, int payload_length, int header_offset, char *des_port_name,
                uint16_t des_port)
{
    if (!des_port_name)
    {
        printf("Port name not set\n");
        return;
    }

    printf("L7 (Payload): Identified as %s on port %d\nData(%d bytes):\n", des_port_name, des_port, payload_length);
    const u_char *payload = packet + header_offset;
    int to_print = (payload_length > 64) ? 64 : payload_length;
    for (int i = 0; i < to_print; i += 16)
    {
        for (int j = i; j < i + 16 && j < to_print; j++)
        {
            printf("%02x ", payload[j]);
        }
        printf(" ");
        for (int j = i; j < to_print && j < i + 16; j++)
        {
            printf("%c", isprint(payload[j]) ? payload[j] : '.');
        }
        printf("\n");
    }
}
void l7_handler_complete(const u_char *packet, int payload_length, int header_offset, char *des_port_name,
                         uint16_t des_port)
{
    if (!des_port_name)
    {
        printf("Port name not set\n");
        return;
    }

    printf("L7 (Payload): Identified as %s on port %d\nData(%d bytes):\n", des_port_name, des_port, payload_length);
    const u_char *payload = packet + header_offset;
    int to_print = payload_length;
    for (int i = 0; i < to_print; i += 16)
    {
        for (int j = i; j < i + 16 && j < to_print; j++)
        {
            printf("%02x ", payload[j]);
        }
        printf(" ");
        for (int j = i; j < to_print && j < i + 16; j++)
        {
            printf("%c", isprint(payload[j]) ? payload[j] : '.');
        }
        printf("\n");
    }
}
void print_full_frame_dump(const u_char *packet, int len)
{
    printf("\n--- Full Packet Frame Dump (%d bytes) ---\n", len);
    for (int i = 0; i < len; i += 16)
    {
        for (int j = i; j < i + 16 && j < len; j++)
        {
            printf("%02x ", packet[j]);
        }

        if (len - i < 16) // padding
        {
            for (int k = 0; k < (16 - (len - i)); k++)
            {
                printf("   ");
            }
        }
        
        printf(" ");

        for (int j = i; j < len && j < i + 16; j++)
        {
            printf("%c", isprint(packet[j]) ? packet[j] : '.');
        }
        printf("\n");
    }
}
uint16_t l4_tcp_handler(const u_char *packet, int header_length, char **des_port_name,
                        uint16_t *des_port)
{
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + ETHER_HDR_LEN + header_length);
    uint16_t src_port = ntohs(tcp_header->th_sport);
    *des_port = ntohs(tcp_header->th_dport);

    if (*des_port == 80)
        *des_port_name = strdup("HTTP");
    else if (*des_port == 443)
        *des_port_name = strdup("HTTPS");
    else if (*des_port == 53)
        *des_port_name = strdup("DNS");
    else
        *des_port_name = strdup("Unknown");

    tcp_seq seq_num = ntohl(tcp_header->th_seq);
    tcp_seq ack_num = ntohl(tcp_header->th_ack);
    uint16_t window_size = ntohs(tcp_header->th_win);
    uint16_t tcp_header_len = tcp_header->th_off * 4;
    uint16_t checksum = ntohs(tcp_header->th_sum);

    printf("L4 (TCP) Src Port: %u | Dst Port: %u (%s) | Seq Num: %u | Ack Num: %u | Flags: %s | Window Size: %u | Header Length %u | Checksum: %u\n", src_port, *des_port, *des_port_name, seq_num, ack_num, tcp_flags_to_string(tcp_header->th_flags), window_size, tcp_header_len, checksum);
    return tcp_header_len;
}

uint16_t l4_udp_handler(const u_char *packet, int header_length, char **des_port_name,
                        uint16_t *des_port)
{
    struct udphdr *udp_header = (struct udphdr *)(packet + ETHER_HDR_LEN + header_length);
    uint16_t src_port = ntohs(udp_header->uh_sport);
    *des_port = ntohs(udp_header->uh_dport);
    uint16_t length = ntohs(udp_header->uh_ulen);
    uint16_t checksum = ntohs(udp_header->uh_sum);

    if (*des_port == 80)
        *des_port_name = strdup("HTTP");
    else if (*des_port == 443)
        *des_port_name = strdup("HTTPS");
    else if (*des_port == 53)
        *des_port_name = strdup("DNS");
    else
        *des_port_name = strdup("Unknown");

    printf("L4 (UDP) Src Port: %u | Dst Port: %u (%s) | Length: %u | Checksum: %u\n", src_port, *des_port, *des_port_name, length, checksum);
    return 8;
}

// ############## LLM Generated Code Starts ##############
char *mac_to_string(const u_char *mac)
{
    static char mac_str[18]; // Static to persist after return
    snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return mac_str;
}

char *ipv4_flags_to_string(uint16_t ip_off_field)
{
    static char buffer[20];
    buffer[0] = '\0'; // Start with an empty string

    // The ip_off field from the packet is in network byte order,
    // so we must convert it to host byte order before checking the flags.
    uint16_t flags = ntohs(ip_off_field);

    // Check each flag using a bitwise AND
    if (flags & IP_RF)
    {
        strcat(buffer, "[RF] "); // Reserved Flag
    }
    if (flags & IP_DF)
    {
        strcat(buffer, "[DF] "); // Don't Fragment
    }
    if (flags & IP_MF)
    {
        strcat(buffer, "[MF] "); // More Fragments
    }

    // If no flags were set, provide a default string for cleaner output
    if (buffer[0] == '\0')
    {
        strcpy(buffer, "[None]");
    }

    return buffer;
}

// ############## LLM Generated Code Ends ################

void sniff_all_callback(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet)
{
    if (!inspection_mode)
    {
        if (packet_count < MAX_PACKETS)
        {
            packet_storage[packet_count].header = *pkthdr;
            packet_storage[packet_count].packet_data = malloc(pkthdr->caplen);

            if (packet_storage[packet_count].packet_data == NULL)
            {
                perror("packet malloc failed");
                return;
            }
            memcpy(packet_storage[packet_count].packet_data, packet, pkthdr->caplen);

            packet_count++;
        }
    }
    int bytes_to_print = (pkthdr->caplen > 16) ? 16 : pkthdr->caplen;

    struct ether_header *ethernethead = (struct ether_header *)packet;
    char *ethernet_type;
    if (ntohs(ethernethead->ether_type) == ETHERTYPE_IP)
        ethernet_type = strdup("IPv4");
    else if (ntohs(ethernethead->ether_type) == ETHERTYPE_ARP)
        ethernet_type = strdup("ARP");
    else if (ntohs(ethernethead->ether_type) == ETHERTYPE_IPV6)
        ethernet_type = strdup("IPv6");
    else
        ethernet_type = strdup("Unknown");

    if (!strcmp(ethernet_type, "IPv4"))
    {
        // if (filter_flag && (filter_choice >> ARP) & 1)
        //     return;
        struct ip *ip_header = (struct ip *)(packet + ETHER_HDR_LEN);
        int header_length = ip_header->ip_hl * 4; // as iplen is 4 bits (0-15) , but ipheader is constrained to be 20-60 bytes, and iplen needs to be atleast 5. To calculate number of bytes, we get 32*ip_hl/8, so multiplied by 4.

        char *protocol;
        if (ip_header->ip_p == IPPROTO_TCP)
        {
            protocol = strdup("TCP");
            if (filter_flag && ((filter_choice >> TCP) & 1) == 0)
                return;
            struct tcphdr *tcp_header = (struct tcphdr *)(packet + ETHER_HDR_LEN + header_length);
            int des_port_temp = ntohs(tcp_header->th_dport);
            if (filter_flag && ((((filter_choice >> HTTP) & 1) == 0 && des_port_temp == 80) ||
                                (((filter_choice >> HTTPS) & 1) == 0 && des_port_temp == 443) ||
                                (((filter_choice >> DNS) & 1) == 0 && des_port_temp == 53)))
            {
                free(ethernet_type);
                return;
            }
        }
        else if (ip_header->ip_p == IPPROTO_UDP)
        {
            protocol = strdup("UDP");
            if (filter_flag && ((filter_choice >> UDP) & 1) == 0)
                return;
            struct udphdr *udp_header = (struct udphdr *)(packet + ETHER_HDR_LEN + header_length);
            int des_port_temp = ntohs(udp_header->uh_dport);
            if (filter_flag && ((((filter_choice >> HTTP) & 1) == 0 && des_port_temp == 80) ||
                                (((filter_choice >> HTTPS) & 1) == 0 && des_port_temp == 443) ||
                                (((filter_choice >> DNS) & 1) == 0 && des_port_temp == 53)))
            {
                free(ethernet_type);
                return;
            }
        }
        else
        {
            protocol = strdup("Unknown");
            if (filter_flag && (((filter_choice >> TCP) & 1) == 1 || ((filter_choice >> UDP) & 1) == 1))
                return;
            if (filter_flag && (((filter_choice >> TCP) & 1) || ((filter_choice >> UDP) & 1)))
            {
                return;
            }
        }
        if (filter_flag && ((((filter_choice >> TCP) & 1) == 0 && strcmp(protocol, "TCP") == 0) ||
                            (((filter_choice >> UDP) & 1) == 0 && strcmp(protocol, "UDP") == 0)))
        {
            free(ethernet_type);
            return;
        }
    }
    else if (!strcmp(ethernet_type, "IPv6"))
    {
        // if (filter_flag && ((filter_choice >> ARP) & 1))
        //     return;
        struct ip6_hdr *ip_header = (struct ip6_hdr *)(packet + ETHER_HDR_LEN);

        char *protocol;
        if (ip_header->ip6_nxt == IPPROTO_TCP)
        {
            protocol = strdup("TCP");
            if (filter_flag && ((filter_choice >> TCP) & 1) == 0)
                return;
            struct tcphdr *tcp_header = (struct tcphdr *)(packet + ETHER_HDR_LEN + 40);
            int des_port_temp = ntohs(tcp_header->th_dport);
            if (filter_flag && ((((filter_choice >> HTTP) & 1) == 0 && des_port_temp == 80) || (((filter_choice >> HTTPS) & 1) == 0 && des_port_temp == 443) || (((filter_choice >> DNS) & 1) == 0 && des_port_temp == 53)))
            {
                free(ethernet_type);
                return;
            }
        }
        else if (ip_header->ip6_nxt == IPPROTO_UDP)
        {
            protocol = strdup("UDP");
            struct udphdr *udp_header = (struct udphdr *)(packet + ETHER_HDR_LEN + 40);
            int des_port_temp = ntohs(udp_header->uh_dport);
            if (filter_flag && ((((filter_choice >> HTTP) & 1) == 0 && des_port_temp == 80) || (((filter_choice >> HTTPS) & 1) == 0 && des_port_temp == 443) || (((filter_choice >> DNS) & 1) == 0 && des_port_temp == 53)))
            {
                free(ethernet_type);
                return;
            }
        }
        else
            protocol = strdup("Unknown");

        if (filter_flag && ((((filter_choice >> TCP) & 1) == 0 && strcmp(protocol, "TCP") == 0) ||
                            (((filter_choice >> UDP) & 1) == 0 && strcmp(protocol, "UDP") == 0)))
        {
            free(ethernet_type);
            return;
        }
    }
    else if (!strcmp(ethernet_type, "ARP"))
    {
        if (filter_flag && ((filter_choice >> ARP) & 1) == 0)
        {
            // printf("Hehe: %d", ((filter_choice >> ARP) & 1));
            free(ethernet_type);
            return;
        }
    }

    print_hex_bytes(packet, bytes_to_print);
    sniffer_data_t *get_id = (sniffer_data_t *)(user_data);
    printf("ID: %ld\n", get_id->packet_id++);
    printf("Timestamp: %ld.%06ld\n", (long)pkthdr->ts.tv_sec, (long)pkthdr->ts.tv_usec);
    printf("Captured Length: %d bytes\n", pkthdr->caplen);

    printf("L2 (Ethernet) : Dst Mac: %s | Src Mac: %s | Ethertype: %s \n",
           mac_to_string(ethernethead->ether_dhost),
           mac_to_string(ethernethead->ether_shost),
           ethernet_type);

    char *des_port_name = NULL;
    uint16_t des_port = 0;

    if (!strcmp(ethernet_type, "IPv4"))
    {
        struct ip *ip_header = (struct ip *)(packet + ETHER_HDR_LEN);
        int header_length = ip_header->ip_hl * 4; // as iplen is 4 bits (0-15) , but ipheader is constrained to be 20-60 bytes, and iplen needs to be atleast 5. To calculate number of bytes, we get 32*ip_hl/8, so multiplied by 4.

        char *protocol;
        if (ip_header->ip_p == IPPROTO_TCP)
            protocol = strdup("TCP");
        else if (ip_header->ip_p == IPPROTO_UDP)
            protocol = strdup("UDP");
        else
            protocol = strdup("Unknown");

        printf("L3 (%s): Src IP: %s | Dst IP: %s | Protocol: %s | TTL: %u | Packet ID: %d |\nTotal length: %d | Header length: %d | Flags: %s\n", ethernet_type, inet_ntoa(ip_header->ip_src), inet_ntoa(ip_header->ip_dst), protocol, ip_header->ip_ttl, ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), header_length, ipv4_flags_to_string(ip_header->ip_off));

        int protocol_header_size = 0;
        if (!strcmp(protocol, "TCP"))
        {
            protocol_header_size = l4_tcp_handler(packet, header_length, &des_port_name, &des_port);
        }
        else if (!strcmp(protocol, "UDP"))
        {
            protocol_header_size = l4_udp_handler(packet, header_length, &des_port_name, &des_port);
        }
        if (inspection_mode)
            l7_handler_complete(packet, ntohs(ip_header->ip_len) - header_length - protocol_header_size, protocol_header_size + ETHER_HDR_LEN + header_length, des_port_name, des_port);
        else
            l7_handler(packet, ntohs(ip_header->ip_len) - header_length - protocol_header_size, protocol_header_size + ETHER_HDR_LEN + header_length, des_port_name, des_port);
        free(protocol);
    }
    else if (!strcmp(ethernet_type, "IPv6"))
    {
        struct ip6_hdr *ip_header = (struct ip6_hdr *)(packet + ETHER_HDR_LEN);

        char *protocol;
        if (ip_header->ip6_nxt == IPPROTO_TCP)
            protocol = strdup("TCP");
        else if (ip_header->ip6_nxt == IPPROTO_UDP)
            protocol = strdup("UDP");
        else
            protocol = strdup("Unknown");

        char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &(ip_header->ip6_src), src, sizeof(src));
        inet_ntop(AF_INET6, &(ip_header->ip6_dst), dst, sizeof(dst));

        uint32_t flow_data = ntohl(ip_header->ip6_flow);
        uint8_t traffic_class = (flow_data >> 20) & 0xFF; // 4 bit version 8 bits traffic class 20 bits flow label
        uint32_t flow_label = flow_data & 0x0FFFFF;

        printf("L3 (%s): Src IP: %s | Dst IP: %s | Hop Limit: %u \nNext Header: Protocol: %s | Traffic Class: 0x%02x | Flow Label: 0x%05x | Payload Length: %u\n", ethernet_type, src, dst, ip_header->ip6_hlim, protocol, traffic_class, flow_label, ntohs(ip_header->ip6_plen));
        int protocol_header_size = 0;
        if (!strcmp(protocol, "TCP"))
        {
            protocol_header_size = l4_tcp_handler(packet, 40, &des_port_name, &des_port);
        }
        else if (!strcmp(protocol, "UDP"))
        {
            protocol_header_size = l4_udp_handler(packet, 40, &des_port_name, &des_port);
        }
        if (inspection_mode)
            l7_handler_complete(packet, ntohs(ip_header->ip6_plen) - protocol_header_size, protocol_header_size + ETHER_HDR_LEN + 40, des_port_name, des_port);
        else
            l7_handler(packet, ntohs(ip_header->ip6_plen) - protocol_header_size, protocol_header_size + ETHER_HDR_LEN + 40, des_port_name, des_port);
        free(protocol); // Free protocol string after use
    }
    else if (!strcmp(ethernet_type, "ARP"))
    {
        struct ether_arp *header = (struct ether_arp *)(packet + ETHER_HDR_LEN);
        uint16_t oper = ntohs(header->ea_hdr.ar_op);
        char *operation;
        // ############## LLM Generated Code Starts ################
        switch (oper)
        {
        case 1:
            operation = strdup("ARP Request (1)");
            break;
        case 2:
            operation = strdup("ARP Reply (2)");
            break;
        case 3:
            operation = strdup("RARP Request (3)");
            break;
        case 4:
            operation = strdup("RARP Reply (4)");
            break;
        default:
            operation = strdup("Unknown operation (5)");
        }
        // ############## LLM Generated Code Ends ################
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, header->arp_spa, ip_str, sizeof(ip_str));
        char outp_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, header->arp_tpa, outp_str, sizeof(outp_str));

        printf("Operation: %s | Sender IP: %s | Target IP: %s | Sender MAC: %s | Target MAC: %s\n", operation, ip_str, outp_str, mac_to_string(header->arp_sha), mac_to_string(header->arp_tha));
        printf("HW Type: %d | Proto Type: 0x%04x | HW len: %u | Proto Len: %u\n", ntohs(header->ea_hdr.ar_hrd), ntohs(header->ea_hdr.ar_pro), header->ea_hdr.ar_hln, header->ea_hdr.ar_pln);
        free(operation); // Free operation string after use
    }

    // free the allocated strings
    if (des_port_name != NULL)
    {
        free(des_port_name);
    }
    free(ethernet_type);

    printf("-------------------------------------------------\n");
}
