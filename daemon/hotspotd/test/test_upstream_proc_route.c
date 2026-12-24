#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define if_nametoindex test_if_nametoindex
#include "../upstream.c"

unsigned int test_if_nametoindex(const char *name)
{
    if (strcmp(name, "rmnet_data0") == 0) return 11;
    if (strcmp(name, "rmnet_data3") == 0) return 30;
    if (strcmp(name, "wlan0") == 0) return 40;
    if (strcmp(name, "ppp0") == 0) return 50;
    return 0;
}

static int check_route(const char *fixture, int want_rc, int want_idx)
{
    FILE *f = fmemopen((void *)fixture, strlen(fixture), "r");
    int idx = -1;
    char name[IFNAMSIZ] = {0};
    if (!f) return 1;
    int rc = upstream_detect_via_proc_route_file(f, &idx, name, sizeof(name));
    fclose(f);
    if (rc != want_rc || (rc == 0 && idx != want_idx)) {
        fprintf(stderr, "rc=%d idx=%d name=%s; want rc=%d idx=%d\n",
                rc, idx, name, want_rc, want_idx);
        return 1;
    }
    return 0;
}

#define HEADER "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
#define LOCAL "rmnet_data0 0000000A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n"
#define PRIMARY "rmnet_data3 00000000 00000000 0001 0 0 10 00000000 0 0 0\n"
#define SECONDARY "wlan0 00000000 00000000 0001 0 0 50 00000000 0 0 0\n"
#define PPP_ROUTE "ppp0 00000000 00000000 0001 0 0 1 00000000 0 0 0\n"

int main(void)
{
    int errors = 0;
    errors += check_route(HEADER LOCAL PRIMARY, 0, 30);
    errors += check_route(HEADER LOCAL, -1, 0);
    errors += check_route(HEADER SECONDARY PRIMARY, 0, 30);
    errors += check_route(HEADER PRIMARY "wlan0 00000000 00000000 0001 0 0 10 00000000 0 0 0\n", -1, 0);
    /* 隧道的 metric 更低时仍须选择物理上游，只有隧道时应返回不确定。 */
    errors += check_route(HEADER PRIMARY PPP_ROUTE, 0, 30);
    errors += check_route(HEADER PPP_ROUTE, -1, 0);
    if (errors) fprintf(stderr, "upstream proc route errors=%d\n", errors);
    return errors ? 1 : 0;
}
