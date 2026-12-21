/*
 * This file is part of Open5GS.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "test-common.h"
#include "ogs-diameter-gx.h"

abts_suite *test_netloc_avp(abts_suite *suite);

static void netloc_avp_roundtrip(abts_case *tc, void *data)
{
    struct msg *message = NULL;
    struct msg *decoded = NULL;
    struct msg_hdr *msg_header = NULL;
    struct avp *avp = NULL;
    struct avp_hdr *hdr = NULL;
    union avp_value val;
    uint8_t *buffer = NULL;
    size_t len = 0;

    /* Fixed synthetic value, unrelated to any subscriber. */
    uint8_t timezone[2] = {0, 0};

    ogs_assert(fd_msg_new(
            ogs_diam_gx_cmd_ccr, 0, &message) == 0);

    ogs_assert(fd_msg_hdr(message, &msg_header) == 0);
    msg_header->msg_appl = OGS_DIAM_GX_APPLICATION_ID;

    ogs_assert(fd_msg_avp_new(
            ogs_diam_gx_event_trigger, 0, &avp) == 0);

    memset(&val, 0, sizeof(val));
    val.i32 =
        OGS_DIAM_GX_EVENT_TRIGGER_ACCESS_NETWORK_INFO_REPORT;

    ogs_assert(fd_msg_avp_setvalue(avp, &val) == 0);
    ogs_assert(fd_msg_avp_add(
            message, MSG_BRW_LAST_CHILD, avp) == 0);

    ogs_assert(fd_msg_avp_new(
            ogs_diam_gx_3gpp_ms_timezone, 0, &avp) == 0);

    memset(&val, 0, sizeof(val));
    val.os.data = timezone;
    val.os.len = sizeof(timezone);

    ogs_assert(fd_msg_avp_setvalue(avp, &val) == 0);
    ogs_assert(fd_msg_avp_add(
            message, MSG_BRW_LAST_CHILD, avp) == 0);

    /* Local serialization only. Do not transmit the message. */
    ogs_assert(fd_msg_bufferize(message, &buffer, &len) == 0);
    ogs_assert(fd_msg_parse_buffer(&buffer, len, &decoded) == 0);
    ogs_assert(fd_msg_parse_dict(
            decoded, fd_g_config->cnf_dict, NULL) == 0);

    ogs_assert(fd_msg_search_avp(decoded,
            ogs_diam_gx_event_trigger, &avp) == 0);
    ogs_assert(avp);
    ogs_assert(fd_msg_avp_hdr(avp, &hdr) == 0);

    ABTS_INT_EQUAL(tc,
            OGS_DIAM_GX_EVENT_TRIGGER_ACCESS_NETWORK_INFO_REPORT,
            hdr->avp_value->i32);

    ogs_assert(fd_msg_search_avp(decoded,
            ogs_diam_gx_3gpp_ms_timezone, &avp) == 0);
    ogs_assert(avp);
    ogs_assert(fd_msg_avp_hdr(avp, &hdr) == 0);

    ABTS_INT_EQUAL(tc, OGS_3GPP_VENDOR_ID, hdr->avp_vendor);
    ABTS_INT_EQUAL(tc, sizeof(timezone), hdr->avp_value->os.len);

    if (hdr->avp_value->os.len == sizeof(timezone)) {
        ABTS_INT_EQUAL(tc, 0,
                memcmp(timezone, hdr->avp_value->os.data,
                    sizeof(timezone)));
    }

    fd_msg_free(decoded);
    fd_msg_free(message);
}

abts_suite *test_netloc_avp(abts_suite *suite)
{
    suite = ADD_SUITE(suite)

    abts_run_test(suite, netloc_avp_roundtrip, NULL);

    return suite;
}
