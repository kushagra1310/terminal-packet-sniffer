#include "headerfiles.h"
extern int packet_count;
extern stored_packet packet_storage[MAX_PACKETS];
// ############## LLM Generated Code Begins ##############
void print_packet_summary(int id, stored_packet *packet)
{
    char summary[256] = "Unknown"; // Increased buffer size for long IPv6 addresses

    struct ether_header *eth_header = (struct ether_header *)packet->packet_data;
    uint16_t ether_type = ntohs(eth_header->ether_type);

    if (ether_type == ETHERTYPE_IP)
    {
        struct ip *ip_header = (struct ip *)(packet->packet_data + sizeof(struct ether_header));
        char src_ip[INET_ADDRSTRLEN];
        char dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, sizeof(src_ip));
        inet_ntop(AF_INET, &(ip_header->ip_dst), dst_ip, sizeof(dst_ip));

        if (ip_header->ip_p == IPPROTO_TCP)
        {
            snprintf(summary, sizeof(summary), "IPv4/TCP   | %s -> %s", src_ip, dst_ip);
        }
        else if (ip_header->ip_p == IPPROTO_UDP)
        {
            snprintf(summary, sizeof(summary), "IPv4/UDP   | %s -> %s", src_ip, dst_ip);
        }
        else
        {
            snprintf(summary, sizeof(summary), "IPv4/Other | %s -> %s", src_ip, dst_ip);
        }
    }
    else if (ether_type == ETHERTYPE_IPV6)
    {
        struct ip6_hdr *ip6_header = (struct ip6_hdr *)(packet->packet_data + sizeof(struct ether_header));
        char src_ip[INET6_ADDRSTRLEN];
        char dst_ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &(ip6_header->ip6_src), src_ip, sizeof(src_ip));
        inet_ntop(AF_INET6, &(ip6_header->ip6_dst), dst_ip, sizeof(dst_ip));

        if (ip6_header->ip6_nxt == IPPROTO_TCP)
        {
            snprintf(summary, sizeof(summary), "IPv6/TCP   | %s -> %s", src_ip, dst_ip);
        }
        else if (ip6_header->ip6_nxt == IPPROTO_UDP)
        {
            snprintf(summary, sizeof(summary), "IPv6/UDP   | %s -> %s", src_ip, dst_ip);
        }
        else
        {
            snprintf(summary, sizeof(summary), "IPv6/Other | %s -> %s", src_ip, dst_ip);
        }
    }
    else if (ether_type == ETHERTYPE_ARP)
    {
        strcpy(summary, "ARP        |"); // Padded for alignment
    }

    printf("ID: %-4d | Timestamp: %ld.%06ld | Len: %-4dB | %s\n",
           id,
           (long)packet->header.ts.tv_sec,
           (long)packet->header.ts.tv_usec,
           packet->header.len,
           summary);
}
// ############## LLM Generated Code ENDS ##############
void inspect_handler()
{
    printf("\n--- Stored Packets from Last Session ---\n");
    for (int i = 1; i <=packet_count; i++)
    {
        print_packet_summary(i, &packet_storage[i-1]);
    }
    printf("Please enter ID of the packet you want to inspect\n");
    int index;
    scanf("%d", &index);
    sniffer_data_t id;
    id.packet_id=index;
    // const struct pcap_pkthdr *pkthdr;
    sniff_all_callback((u_char*)&id, &(packet_storage[index-1].header),packet_storage[index-1].packet_data);
    
    print_full_frame_dump(packet_storage[index-1].packet_data, packet_storage[index-1].header.caplen);
    printf("----------------------------------------\n");
}
