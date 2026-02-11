#ifndef MAVLINK_NETWORK_H
#define MAVLINK_NETWORK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// mavlink
#include "common/mavlink.h"

#define MAX_PACKET_SIZE 2048
#define BROADCAST_ADDR "127.255.255.255"
#define MAVLINK_COMPONENT_ID 200  // component id

// msg types
typedef enum {
    IBMPS_MSG_DELEGATION = 1,
    IBMPS_MSG_PROXY_KEY_REQUEST,
    IBMPS_MSG_PROXY_KEY_RESPONSE,
    IBMPS_MSG_SIGN_COMMIT,
    IBMPS_MSG_SIGN_PARTIAL,
    IBMPS_MSG_VERIFY_REQUEST,
    IBMPS_MSG_VERIFY_RESPONSE,
    IBMPS_MSG_HEARTBEAT
} IBMPSMessageType;

// network context
typedef struct {
    int sock_fd;
    uint16_t local_port;
    struct sockaddr_in broadcast_addr;
    uint8_t system_id;      // mavlink system id
    uint16_t seq_num;       // seq num
    mavlink_status_t mav_status;  // parser status
} MavlinkContext;

// init
int mavlink_network_init(MavlinkContext *ctx, uint16_t port, uint8_t system_id);
void mavlink_network_cleanup(MavlinkContext *ctx);

// send
int mavlink_broadcast_ibmps(MavlinkContext *ctx, IBMPSMessageType type, const void *payload, size_t len);
int mavlink_send_ibmps(MavlinkContext *ctx, IBMPSMessageType type, const void *payload, size_t len, 
                       const char *dest_ip, uint16_t dest_port);

// receive

int mavlink_receive_ibmps(MavlinkContext *ctx, uint8_t *src_system_id, 
                          void *payload, size_t max_len, char *sender_ip);

// timeout
int mavlink_set_timeout(MavlinkContext *ctx, int timeout_ms);

// heartbeat
int mavlink_send_heartbeat(MavlinkContext *ctx);

#endif
