#include "headerfiles.h"
pcap_if_t* list_all_network_devices()
{
    pcap_if_t* devices;
    char error_buffer[PCAP_ERRBUF_SIZE]; // to store any errors

    if(pcap_findalldevs(&devices, error_buffer)==-1)
    {
        perror("pcap_finalldevs failed");
        return NULL;
    }
    printf("List of network interfaces found:\n");
    int count = 0;
    pcap_if_t* cur=devices;
    while (cur)
    {
        printf("%d) %s\n", ++count, cur->name);
        cur=cur->next;
    }
    return devices;
}
