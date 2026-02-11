#include "mavlink_network.h"

int mavlink_network_init(MavlinkContext *ctx, uint16_t port, uint8_t system_id) {
    ctx->local_port = port;
    ctx->system_id = system_id;
    ctx->seq_num = 0;
    memset(&ctx->mav_status, 0, sizeof(ctx->mav_status));
    
    // create socket
    ctx->sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->sock_fd < 0) {
        perror("[MAVLink] socket");
        return -1;
    }
    
    // broadcast
    int broadcast_enable = 1;
    if (setsockopt(ctx->sock_fd, SOL_SOCKET, SO_BROADCAST, &broadcast_enable, sizeof(broadcast_enable)) < 0) {
        perror("[MAVLink] setsockopt SO_BROADCAST");
        close(ctx->sock_fd);
        return -1;
    }
    
    // reuse addr
    int reuse = 1;
    setsockopt(ctx->sock_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
    setsockopt(ctx->sock_fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
    
    // bind
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = INADDR_ANY;
    local_addr.sin_port = htons(port);
    
    if (bind(ctx->sock_fd, (struct sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
        perror("[MAVLink] bind");
        close(ctx->sock_fd);
        return -1;
    }
    
    // broadcast addr
    memset(&ctx->broadcast_addr, 0, sizeof(ctx->broadcast_addr));
    ctx->broadcast_addr.sin_family = AF_INET;
    ctx->broadcast_addr.sin_addr.s_addr = inet_addr(BROADCAST_ADDR);
    ctx->broadcast_addr.sin_port = htons(port);
    
    printf("[MAVLink] Initialized on port %d, system_id=%u\n", port, system_id);
    return 0;
}

void mavlink_network_cleanup(MavlinkContext *ctx) {
    if (ctx->sock_fd >= 0) {
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }
}

// pack and send
static int _send_encapsulated(MavlinkContext *ctx, IBMPSMessageType type, 
                               const void *payload, size_t len,
                               struct sockaddr_in *dest_addr) {
    if (len > 252) {  // 253 - 1 byte for type
        fprintf(stderr, "[MAVLink] Payload too large: %zu > 252\n", len);
        return -1;
    }
    
    // build payload
    uint8_t data[253];
    memset(data, 0, sizeof(data));
    data[0] = (uint8_t)type;
    if (payload && len > 0) {
        memcpy(data + 1, payload, len);
    }
    
    // pack msg
    mavlink_message_t msg;
    uint16_t msg_len = mavlink_msg_encapsulated_data_pack(
        ctx->system_id,
        MAVLINK_COMPONENT_ID,
        &msg,
        ctx->seq_num++,
        data
    );
    
    // serialize
    uint8_t buffer[MAVLINK_MAX_PACKET_LEN];
    uint16_t buf_len = mavlink_msg_to_send_buffer(buffer, &msg);
    
    // send udp
    ssize_t sent = sendto(ctx->sock_fd, buffer, buf_len, 0,
                          (struct sockaddr*)dest_addr, sizeof(*dest_addr));
    if (sent < 0) {
        perror("[MAVLink] sendto");
        return -1;
    }
    
    return 0;
}

int mavlink_broadcast_ibmps(MavlinkContext *ctx, IBMPSMessageType type, const void *payload, size_t len) {
    return _send_encapsulated(ctx, type, payload, len, &ctx->broadcast_addr);
}

int mavlink_send_ibmps(MavlinkContext *ctx, IBMPSMessageType type, const void *payload, size_t len,
                       const char *dest_ip, uint16_t dest_port) {
    struct sockaddr_in dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_addr.s_addr = inet_addr(dest_ip);
    dest_addr.sin_port = htons(dest_port);
    
    return _send_encapsulated(ctx, type, payload, len, &dest_addr);
}

int mavlink_receive_ibmps(MavlinkContext *ctx, uint8_t *src_system_id,
                          void *payload, size_t max_len, char *sender_ip) {
    uint8_t buffer[MAX_PACKET_SIZE];
    struct sockaddr_in sender_addr;
    socklen_t addr_len = sizeof(sender_addr);
    
    ssize_t received = recvfrom(ctx->sock_fd, buffer, MAX_PACKET_SIZE, 0,
                                (struct sockaddr*)&sender_addr, &addr_len);
    if (received < 0) {
        return -1; // Timeout or error
    }
    
    if (sender_ip) {
        strcpy(sender_ip, inet_ntoa(sender_addr.sin_addr));
    }
    
    // parse msgs
    mavlink_message_t msg;
    for (int i = 0; i < received; i++) {
        if (mavlink_parse_char(MAVLINK_COMM_0, buffer[i], &msg, &ctx->mav_status)) {
            // skip own
            if (msg.sysid == ctx->system_id) {
                continue;
            }
            
            if (src_system_id) {
                *src_system_id = msg.sysid;
            }
            
            // handle types
            switch (msg.msgid) {
                case MAVLINK_MSG_ID_HEARTBEAT: {
                    // heartbeat
                    printf("[MAVLink] Heartbeat from system %u\n", msg.sysid);
                    return 0;
                }
                
                case MAVLINK_MSG_ID_ENCAPSULATED_DATA: {
                    // decode
                    mavlink_encapsulated_data_t enc_data;
                    mavlink_msg_encapsulated_data_decode(&msg, &enc_data);
                    
                    // extract type
                    IBMPSMessageType ibmps_type = (IBMPSMessageType)enc_data.data[0];
                    
                    // copy payload
                    size_t payload_len = (max_len < 252) ? max_len : 252;
                    if (payload && payload_len > 0) {
                        memcpy(payload, enc_data.data + 1, payload_len);
                    }
                    
                    printf("[MAVLink] IBMPS msg type=%d from sys=%u (seq=%u)\n", 
                           ibmps_type, msg.sysid, enc_data.seqnr);
                    return ibmps_type;
                }
                
                default:
                    printf("[MAVLink] Unknown msg_id=%u from sys=%u\n", msg.msgid, msg.sysid);
                    break;
            }
        }
    }
    
    return 0; // no msg
}

int mavlink_set_timeout(MavlinkContext *ctx, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    if (setsockopt(ctx->sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("[MAVLink] setsockopt SO_RCVTIMEO");
        return -1;
    }
    return 0;
}

int mavlink_send_heartbeat(MavlinkContext *ctx) {
    mavlink_message_t msg;
    
    // pack heartbeat
    mavlink_msg_heartbeat_pack(
        ctx->system_id,
        MAVLINK_COMPONENT_ID,
        &msg,
        MAV_TYPE_GENERIC,           // type
        MAV_AUTOPILOT_GENERIC,      // autopilot
        MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, // base_mode
        0,                          // custom_mode
        MAV_STATE_ACTIVE            // system_status
    );
    
    // Serialize to buffer
    uint8_t buffer[MAVLINK_MAX_PACKET_LEN];
    uint16_t buf_len = mavlink_msg_to_send_buffer(buffer, &msg);
    
    // broadcast
    ssize_t sent = sendto(ctx->sock_fd, buffer, buf_len, 0,
                          (struct sockaddr*)&ctx->broadcast_addr, 
                          sizeof(ctx->broadcast_addr));
    if (sent < 0) {
        perror("[MAVLink] sendto heartbeat");
        return -1;
    }
    
    return 0;
}
