#include "headerfiles.h"
#include <fcntl.h>
#include <sys/select.h>
#include <unistd.h>

pcap_t *current_handle;
int filter_flag = 0;
int filter_choice = 0;

stored_packet packet_storage[MAX_PACKETS];
int packet_count=0;
int inspection_mode=0;

volatile int break_capture = 0;  // Flag for Ctrl+C

void clear_packet_storage()
{
    for (int i = 0; i < packet_count; i++)
    {
        free(packet_storage[i].packet_data);
        packet_storage[i].packet_data = NULL;
    }
    packet_count = 0;
}

void sigint_handler(int signum)
{
    break_capture = 1;
    if (current_handle)
        pcap_breakloop(current_handle);
}

void cleanup_and_exit()
{
    if (current_handle)
    {
        pcap_close(current_handle);
        current_handle = NULL;
    }
    printf("\nThanks for using C-Shark! Cleanly exiting...\n");
    exit(0);
}
// ############## LLM Generated Code Begins ##############
// Set file descriptor to non-blocking mode
void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// Capture packets with select monitoring stdin for Ctrl+D
void capture_packets_with_exit_check(pcap_t *handle, int max_packets, pcap_handler callback, u_char *user_data)
{
    int total_captured = 0;
    break_capture = 0;
    
    // Get pcap file descriptor
    int pcap_fd = pcap_get_selectable_fd(handle);
    if (pcap_fd == -1)
    {
        fprintf(stderr, "Error: pcap_get_selectable_fd failed\n");
        return;
    }
    
    // Set pcap to non-blocking mode
    char errbuf[PCAP_ERRBUF_SIZE];
    if (pcap_setnonblock(handle, 1, errbuf) == -1)
    {
        fprintf(stderr, "Error setting non-blocking: %s\n", errbuf);
        return;
    }
    
    // Set stdin to non-blocking
    int stdin_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    fcntl(STDIN_FILENO, F_SETFL, stdin_flags | O_NONBLOCK);
    
    fd_set readfds;
    struct timeval tv;
    
    while (total_captured < max_packets && !break_capture)
    {
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);
        FD_SET(pcap_fd, &readfds);
        
        int max_fd = (pcap_fd > STDIN_FILENO) ? pcap_fd : STDIN_FILENO;
        
        // Timeout of 100ms
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        
        int ret = select(max_fd + 1, &readfds, NULL, NULL, &tv);
        
        if (ret < 0)
        {
            if (errno == EINTR)
                continue;
            perror("select error");
            break;
        }
        
        // Check stdin for Ctrl+D
        if (FD_ISSET(STDIN_FILENO, &readfds))
        {
            char buf[1];
            int n = read(STDIN_FILENO, buf, 1);
            if (n == 0)  // EOF (Ctrl+D)
            {
                // Restore stdin to blocking mode before exit
                fcntl(STDIN_FILENO, F_SETFL, stdin_flags);
                cleanup_and_exit();
            }
            else if (n > 0)
            {
                // Put character back for later processing
                // (though we shouldn't be reading during capture normally)
            }
        }
        
        // Check pcap for packets
        if (FD_ISSET(pcap_fd, &readfds) || ret == 0)
        {
            // Try to capture packets
            int to_capture = max_packets - total_captured;
            int captured = pcap_dispatch(handle, to_capture, callback, user_data);
            
            if (captured > 0)
            {
                total_captured += captured;
            }
            else if (captured == -1)
            {
                fprintf(stderr, "Error during packet capture: %s\n", pcap_geterr(handle));
                break;
            }
            else if (captured == -2)
            {
                // pcap_breakloop was called (Ctrl+C)
                break;
            }
        }
    }
    
    // Restore stdin to blocking mode
    fcntl(STDIN_FILENO, F_SETFL, stdin_flags);
}
// ############## LLM Generated Code Ends ##############
int main()
{
    signal(SIGINT, sigint_handler);
    char error_buffer[PCAP_ERRBUF_SIZE]; // to store any errors
    pcap_if_t *device_list = list_all_network_devices();
    printf("Select an interface to sniff: \n");

    int index;
    if (scanf("%d", &index) != 1)
    {
        if (feof(stdin))
        {
            cleanup_and_exit();
        }
    }
    
    pcap_if_t *cur = device_list;
    pcap_if_t *selected = NULL;

    while (index > 1 && cur != NULL)
    {
        cur = cur->next;
        index--;
    }
    if (!cur)
    {
        printf("Invalid interface selection request.\n");
        return 1;
    }
    else
    {
        printf("Interface selected: %s\n", cur->name);
        selected = cur;
    }
    
    while (1)
    {
        if (feof(stdin))
        {
            cleanup_and_exit();
        }
        
        printf("Please select an option out of these\n");
        printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters)\n3. Inspect Last Session\n4. Exit C-Shark\n");
        int choice = 0;
        if (scanf("%d", &choice) != 1)
        {
            if (feof(stdin))
            {
                cleanup_and_exit();
            }
            int c;
            while ((c = getchar()) != '\n' && c != EOF);
            if (c == EOF)
            {
                cleanup_and_exit();
            }
            continue;
        }
            
        sniffer_data_t user_data;
        user_data.packet_id = 1;
        current_handle = pcap_open_live(selected->name, 65535, 1, 1000, error_buffer);

        if (choice == 1)
        {
            if (current_handle)
            {
                clear_packet_storage();
                capture_packets_with_exit_check(current_handle, MAX_PACKETS, sniff_all_callback, (u_char *)&user_data);
            }
            else
            {
                clear_packet_storage();
                printf("Couldn't open, skill issue\n");
            }
        }
        else if (choice == 2)
        {
            filter_flag = 1;
            printf("Choose your filters in bits in order HTTP HTTPS DNS ARP TCP UDP\n");
            if (scanf("%d", &filter_choice) != 1)
            {
                if (feof(stdin))
                {
                    filter_flag = 0;
                    cleanup_and_exit();
                }
                // Clear invalid input
                int c;
                while ((c = getchar()) != '\n' && c != EOF);
                if (c == EOF)
                {
                    filter_flag = 0;
                    cleanup_and_exit();
                }
                filter_flag = 0;
                continue;
            }
            if (current_handle)
            {
                clear_packet_storage();
                capture_packets_with_exit_check(current_handle, MAX_PACKETS, sniff_all_callback, (u_char *)&user_data);
            }
            else
            {
                clear_packet_storage();
                printf("Couldn't open, skill issue\n");
            }
            filter_flag = 0;
        }
        else if(choice==3)
        {
            if(packet_count==0)
            {
                printf("No session has been run yet.\n");
                continue;
            }
            inspection_mode=1;
            inspect_handler();
            inspection_mode=0;

            if (feof(stdin))
            {
                cleanup_and_exit();
            }
        }
        else if(choice==4)
        {
            cleanup_and_exit();
        }
        
        if (current_handle)
        {
            pcap_close(current_handle);
            current_handle = NULL;
        }
    }
    
    clear_packet_storage();
    pcap_freealldevs(device_list);
    return 0;
}
