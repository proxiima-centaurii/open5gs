/*
 * Copyright (C) 2026 by Sukchan Lee <acetcom@gmail.com>
 *
 * This file is part of Open5GS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "smf/context.h"
#include "smf/gx-handler.h"
#include "core/abts.h"

static void test_netloc_session_lifecycle(abts_case *tc, void *data)
{
    smf_sess_t *first = ogs_calloc(1, sizeof(*first));
    smf_sess_t *second = ogs_calloc(1, sizeof(*second));
    ogs_diam_gx_message_t *message =
        ogs_calloc(1, sizeof(*message));

    ogs_assert(first && second && message);

    /* Synthetic request metadata: no subscriber location data. */
    message->event_trigger_present = true;
    message->access_network_info_report = true;

    /* Unnegotiated capability must not activate request state. */
    smf_gx_update_netloc_request_state(first, message);
    ABTS_INT_EQUAL(tc, 0, first->gx_netloc_event_requested);

    /* Simulated capability state for this unit test only. */
    first->gx_negotiated_feature_list_1 =
        OGS_DIAM_GX_FEATURE_NETLOC;

    smf_gx_update_netloc_request_state(first, message);
    smf_gx_update_netloc_request_state(second, message);

    ABTS_INT_EQUAL(tc, 1, first->gx_netloc_event_requested);
    ABTS_INT_EQUAL(tc, 0, second->gx_netloc_event_requested);

    /* Absent trigger list preserves existing session state. */
    memset(message, 0, sizeof(*message));
    smf_gx_update_netloc_request_state(first, message);

    ABTS_INT_EQUAL(tc, 1, first->gx_netloc_event_requested);

    /* Replacement without NetLoc clears request metadata. */
    message->event_trigger_present = true;
    smf_gx_update_netloc_request_state(first, message);

    ABTS_INT_EQUAL(tc, 0, first->gx_netloc_event_requested);

    /* Capability withdrawal clears pending request metadata. */
    first->gx_netloc_event_requested = true;
    first->gx_negotiated_feature_list_1 = 0;
    message->access_network_info_report = true;

    smf_gx_update_netloc_request_state(first, message);
    ABTS_INT_EQUAL(tc, 0, first->gx_netloc_event_requested);

    /* Session cleanup clears request metadata. */
    first->gx_negotiated_feature_list_1 =
        OGS_DIAM_GX_FEATURE_NETLOC;
    first->gx_netloc_event_requested = true;
    smf_gx_update_netloc_request_state(first, NULL);

    ABTS_INT_EQUAL(tc, 0, first->gx_netloc_event_requested);
    ABTS_INT_EQUAL(tc, 0, second->gx_netloc_event_requested);

    ogs_free(message);
    ogs_free(second);
    ogs_free(first);
}

static void test_netloc_session_handlers(abts_case *tc, void *data)
{
    smf_sess_t *sess = ogs_calloc(1, sizeof(*sess));
    ogs_diam_gx_message_t *message =
        ogs_calloc(1, sizeof(*message));
    ogs_gtp_xact_t *xact = ogs_calloc(1, sizeof(*xact));

    ogs_assert(sess && message && xact);

    /* Rejection must clear previously active request metadata. */
    sess->gx_negotiated_feature_list_1 =
        OGS_DIAM_GX_FEATURE_NETLOC;
    sess->gx_netloc_event_requested = true;

    message->result_code = ER_DIAMETER_AUTHENTICATION_REJECTED;
    message->event_trigger_present = true;
    message->access_network_info_report = true;

    ABTS_INT_EQUAL(tc, ER_DIAMETER_AUTHENTICATION_REJECTED,
            smf_gx_handle_cca_initial_request(sess, message, xact));

    ABTS_INT_EQUAL(tc, 0, sess->gx_netloc_event_requested);

    ABTS_INT_EQUAL(tc, 0, sess->gx_negotiated_feature_list_1);

    /* Termination must clear previously active request metadata. */
    sess->gx_netloc_event_requested = true;

    memset(message, 0, sizeof(*message));

    ABTS_INT_EQUAL(tc, ER_DIAMETER_SUCCESS,
            smf_gx_handle_cca_termination_request(sess, message, xact));

    ABTS_INT_EQUAL(tc, 0, sess->gx_netloc_event_requested);

    ogs_free(xact);
    ogs_free(message);
    ogs_free(sess);
}

abts_suite *test_smf_netloc(abts_suite *suite)
{
    suite = ADD_SUITE(suite);

    abts_run_test(suite, test_netloc_session_lifecycle, NULL);
    abts_run_test(suite, test_netloc_session_handlers, NULL);

    return suite;
}
