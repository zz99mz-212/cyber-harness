#ifndef CYBER_RD_BRIDGE_ABI_H
#define CYBER_RD_BRIDGE_ABI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CYBER_RD_BRIDGE_ABI_VERSION 0x00010000u

typedef struct alignas(64) CyberRdObjective {
    char     objective_id[64];
    char     project_id[64];
    char     metric_id[64];
    double   target_value;
    double   mde;
    uint32_t priority_q16;
    uint32_t flags;
} CyberRdObjective;

typedef struct alignas(64) CyberRdScheduleWindow {
    uint64_t start_ns;
    uint64_t end_ns;
    uint32_t max_wip;
    uint32_t quiet_mode;
    uint8_t  reserved[40];
} CyberRdScheduleWindow;

typedef void (*CyberRdEventCallback)(const char* event_json, uint32_t len, void* user_ctx);

int32_t rd_submit_objective(const CyberRdObjective* obj, char* out_receipt, uint32_t cap);
int32_t rd_schedule_window(const CyberRdScheduleWindow* win);
int32_t rd_stream_events(uint64_t from_lamport_seq, CyberRdEventCallback cb, void* user_ctx);
int32_t rd_approve_or_redirect(const char* objective_id, int32_t approve, const char* redirect_json);

#ifdef __cplusplus
}
#endif

#endif /* CYBER_RD_BRIDGE_ABI_H */
