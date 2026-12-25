#include "config.h"
#include "server.h"
#include "ui.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static s5_config_t g_cfg;
static s5_server_t g_srv;

static void on_signal(int sig) {
    (void)sig;
    s5_server_request_stop(&g_srv);
}

static void server_entry(void) {
    if (s5_server_init(&g_srv, &g_cfg) != 0) {
        return;
    }
    s5_server_run(&g_srv);
    s5_server_fini(&g_srv);
}

int main(int argc, char **argv) {
    s5_config_init_defaults(&g_cfg);
    int prc = s5_config_parse_args(&g_cfg, argc, argv);
    if (prc > 0) return 0;
    if (prc < 0) return 1;

    s5_log_set_level(g_cfg.log_level);

    (void)signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, S5_NULL);
    (void)sigaction(SIGTERM, &sa, S5_NULL);

    /* Configure vCPU count BEFORE ui_Init() */
    if (g_cfg.vcpus > 0) {
        if (ui_SetNVCPUs(g_cfg.vcpus) != 0) {
            S5_LOGE("ui_SetNVCPUs(%lld) failed", (long long)g_cfg.vcpus);
            return 1;
        }
    }

    if (ui_Init() != 0) {
        S5_LOGE("ui_Init() failed (check Linux io_uring kernel support)");
        return 1;
    }

    /* Tune apeiroha/ui runtime for low memory footprint & low idle CPU */
    ui_StackTrimPolicy trim = UI_STACK_TRIM_DONTNEED;
    if (g_cfg.stack_trim == S5_TRIM_NONE) trim = UI_STACK_TRIM_NONE;
    else if (g_cfg.stack_trim == S5_TRIM_FREE) trim = UI_STACK_TRIM_FREE;

    (void)ui_SetStackTrimPolicy(trim);
    if (g_cfg.stack_limit_mb > 0) {
        size_t limit_bytes = (size_t)g_cfg.stack_limit_mb * 1024ULL * 1024ULL;
        (void)ui_SetStackMemoryLimit(limit_bytes);
    }
    (void)ui_SetIdleWaitMs(g_cfg.idle_wait_ms);
    (void)ui_SetIOSpinIters(g_cfg.io_spin_iters);
    (void)ui_SetYieldIOMask(g_cfg.yield_io_mask);

    (void)ui_Go(server_entry);
    ui_Run();
    ui_Fini();

    return 0;
}
