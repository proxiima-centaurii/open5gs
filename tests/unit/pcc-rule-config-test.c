/*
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
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "ogs-app.h"
#include "ogs-diameter-gx.h"
#include "core/abts.h"

#define SESSION_HEAD \
    "session:\n" \
    "  - name: internet\n" \
    "    type: 3\n" \
    "    ambr:\n" \
    "      downlink: { value: 1, unit: 3 }\n" \
    "      uplink: { value: 1, unit: 3 }\n" \
    "    qos:\n" \
    "      index: 9\n" \
    "      arp: { priority_level: 8, pre_emption_vulnerability: 1, " \
                "pre_emption_capability: 1 }\n" \
    "    pcc_rule:\n"

#define FULL_ARP \
    "arp: { priority_level: 1, pre_emption_vulnerability: 1, " \
          "pre_emption_capability: 1 }"

/* A skipped rule (no ARP) must not pass its flows to the next rule */
static const char *skipped_rule_flows =
    SESSION_HEAD
    "      - qos:\n"
    "          index: 1\n"
    "        flow:\n"
    "          - direction: 2\n"
    "            description: \"permit out udp from 10.0.0.1 to assigned\"\n"
    "      - qos:\n"
    "          index: 5\n"
    "          " FULL_ARP "\n"
    "        flow:\n"
    "          - direction: 1\n"
    "            description: \"permit out udp from 10.0.0.2 to assigned\"\n";

/* A skipped rule must not pass its QCI to a next rule that has none */
static const char *skipped_rule_qos =
    SESSION_HEAD
    "      - qos:\n"
    "          index: 1\n"
    "      - qos:\n"
    "          " FULL_ARP "\n";

/* A flow with only a direction must not merge with the next flow */
static const char *partial_flows =
    SESSION_HEAD
    "      - qos:\n"
    "          index: 5\n"
    "          " FULL_ARP "\n"
    "        flow:\n"
    "          - direction: 2\n"
    "          - description: \"permit out udp from 10.0.0.3 to assigned\"\n";

static ogs_session_data_t *parse_rv(abts_case *tc, const char *yaml,
        yaml_document_t *document, int expected)
{
    yaml_parser_t parser;
    ogs_yaml_iter_t iter;
    ogs_supi_range_t supi_range;
    ogs_s_nssai_t s_nssai;
    ogs_app_policy_conf_t *policy_conf = NULL;
    ogs_app_slice_conf_t *slice_conf = NULL;
    ogs_app_session_conf_t *session_conf = NULL;
    ogs_log_level_e level = ogs_log_get_domain_level(__ogs_app_domain);
    int rv;

    rv = yaml_parser_initialize(&parser);
    ABTS_TRUE(tc, rv);
    yaml_parser_set_input_string(&parser,
            (const unsigned char *)yaml, strlen(yaml));
    rv = yaml_parser_load(&parser, document);
    yaml_parser_delete(&parser);
    ABTS_TRUE(tc, rv);
    if (!rv)
        return NULL;

    memset(&supi_range, 0, sizeof(supi_range));
    supi_range.num = 1;
    supi_range.start[0] = 999700000000001ULL;
    supi_range.end[0] = 999709999999999ULL;
    policy_conf = ogs_app_policy_conf_add(&supi_range, NULL);
    ABTS_PTR_NOTNULL(tc, policy_conf);

    s_nssai.sst = 1;
    s_nssai.sd.v = OGS_S_NSSAI_NO_SD_VALUE;
    slice_conf = ogs_app_slice_conf_add(policy_conf, &s_nssai);
    ABTS_PTR_NOTNULL(tc, slice_conf);

    ogs_yaml_iter_init(&iter, document);
    rv = ogs_yaml_iter_next(&iter);
    ABTS_TRUE(tc, rv);

    /* The skipped rules log a warning and the rejected configs an error;
     * keep the test output clean */
    ogs_log_set_domain_level(__ogs_app_domain,
            expected == OGS_OK ? OGS_LOG_ERROR : OGS_LOG_FATAL);
    rv = ogs_app_parse_session_conf(&iter, slice_conf);
    ogs_log_set_domain_level(__ogs_app_domain, level);
    ABTS_INT_EQUAL(tc, expected, rv);
    if (rv != OGS_OK)
        return NULL;

    session_conf = ogs_app_session_conf_find_by_dnn(slice_conf, "internet");
    ABTS_PTR_NOTNULL(tc, session_conf);
    return session_conf ? &session_conf->data : NULL;
}

static ogs_session_data_t *parse(abts_case *tc, const char *yaml,
        yaml_document_t *document)
{
    return parse_rv(tc, yaml, document, OGS_OK);
}

/* A session with num_of_rule complete rules, the first with num_of_flow
 * flows */
static char *rules_yaml(int num_of_rule, int num_of_flow)
{
    char *yaml = ogs_strdup(SESSION_HEAD);
    int i, j;

    for (i = 0; i < num_of_rule; i++) {
        yaml = ogs_mstrcatf(yaml,
                "      - qos:\n"
                "          index: 5\n"
                "          " FULL_ARP "\n");
        if (i == 0 && num_of_flow) {
            yaml = ogs_mstrcatf(yaml, "        flow:\n");
            for (j = 0; j < num_of_flow; j++)
                yaml = ogs_mstrcatf(yaml,
                        "          - direction: 2\n"
                        "            description: "
                        "\"permit out udp from 10.0.0.%d to assigned\"\n",
                        j + 1);
        }
    }

    return yaml;
}

static void pcc_rule_skipped_rule_flows(abts_case *tc, void *data)
{
    yaml_document_t document;
    ogs_session_data_t *session_data;

    ogs_app_config_init();
    session_data = parse(tc, skipped_rule_flows, &document);
    if (session_data) {
        ABTS_INT_EQUAL(tc, 1, session_data->num_of_pcc_rule);
        ABTS_STR_EQUAL(tc, "internet-g1", session_data->pcc_rule[0].name);
        ABTS_INT_EQUAL(tc, 5, session_data->pcc_rule[0].qos.index);
        ABTS_INT_EQUAL(tc, 1, session_data->pcc_rule[0].num_of_flow);
        ABTS_INT_EQUAL(tc, OGS_FLOW_DOWNLINK_ONLY,
                session_data->pcc_rule[0].flow[0].direction);
        ABTS_STR_EQUAL(tc, "permit out udp from 10.0.0.2 to assigned",
                session_data->pcc_rule[0].flow[0].description);
    }
    yaml_document_delete(&document);
    ogs_app_config_final();
}

static void pcc_rule_skipped_rule_qos(abts_case *tc, void *data)
{
    yaml_document_t document;
    ogs_session_data_t *session_data;

    ogs_app_config_init();
    session_data = parse(tc, skipped_rule_qos, &document);
    if (session_data)
        ABTS_INT_EQUAL(tc, 0, session_data->num_of_pcc_rule);
    yaml_document_delete(&document);
    ogs_app_config_final();
}

static void pcc_rule_partial_flows(abts_case *tc, void *data)
{
    yaml_document_t document;
    ogs_session_data_t *session_data;

    ogs_app_config_init();
    session_data = parse(tc, partial_flows, &document);
    if (session_data) {
        ABTS_INT_EQUAL(tc, 1, session_data->num_of_pcc_rule);
        ABTS_INT_EQUAL(tc, 0, session_data->pcc_rule[0].num_of_flow);
    }
    yaml_document_delete(&document);
    ogs_app_config_final();
}

/* OGS_MAX_NUM_OF_PCC_RULE rules are accepted */
static void pcc_rule_max_rules(abts_case *tc, void *data)
{
    yaml_document_t document;
    ogs_session_data_t *session_data;
    char *yaml = rules_yaml(OGS_MAX_NUM_OF_PCC_RULE, 0);

    ogs_app_config_init();
    session_data = parse(tc, yaml, &document);
    if (session_data) {
        ABTS_INT_EQUAL(tc, OGS_MAX_NUM_OF_PCC_RULE,
                session_data->num_of_pcc_rule);
        ABTS_STR_EQUAL(tc, "internet-g8",
                session_data->pcc_rule[OGS_MAX_NUM_OF_PCC_RULE-1].name);
    }
    yaml_document_delete(&document);
    ogs_app_config_final();
    ogs_free(yaml);
}

/* One rule more than OGS_MAX_NUM_OF_PCC_RULE is a config error */
static void pcc_rule_too_many_rules(abts_case *tc, void *data)
{
    yaml_document_t document;
    char *yaml = rules_yaml(OGS_MAX_NUM_OF_PCC_RULE+1, 0);

    ogs_app_config_init();
    parse_rv(tc, yaml, &document, OGS_ERROR);
    yaml_document_delete(&document);
    ogs_app_config_final();
    ogs_free(yaml);
}

/* OGS_MAX_NUM_OF_FLOW_IN_PCC_RULE flows are accepted */
static void pcc_rule_max_flows(abts_case *tc, void *data)
{
    yaml_document_t document;
    ogs_session_data_t *session_data;
    char *yaml = rules_yaml(1, OGS_MAX_NUM_OF_FLOW_IN_PCC_RULE);

    ogs_app_config_init();
    session_data = parse(tc, yaml, &document);
    if (session_data) {
        ABTS_INT_EQUAL(tc, 1, session_data->num_of_pcc_rule);
        ABTS_INT_EQUAL(tc, OGS_MAX_NUM_OF_FLOW_IN_PCC_RULE,
                session_data->pcc_rule[0].num_of_flow);
    }
    yaml_document_delete(&document);
    ogs_app_config_final();
    ogs_free(yaml);
}

/* One flow more than OGS_MAX_NUM_OF_FLOW_IN_PCC_RULE is a config error */
static void pcc_rule_too_many_flows(abts_case *tc, void *data)
{
    yaml_document_t document;
    char *yaml = rules_yaml(1, OGS_MAX_NUM_OF_FLOW_IN_PCC_RULE+1);

    ogs_app_config_init();
    parse_rv(tc, yaml, &document, OGS_ERROR);
    yaml_document_delete(&document);
    ogs_app_config_final();
    ogs_free(yaml);
}

static void pcc_rule_access_info_validation(abts_case *tc, void *data)
{
    ABTS_INT_EQUAL(tc, OGS_PCC_ACCESS_INFO_USER_LOCATION,
            ogs_diam_gx_required_access_info_mask(
                OGS_3GPP_VENDOR_ID,
                OGS_DIAM_GX_REQUIRED_ACCESS_INFO_USER_LOCATION));

    ABTS_INT_EQUAL(tc, OGS_PCC_ACCESS_INFO_MS_TIME_ZONE,
            ogs_diam_gx_required_access_info_mask(
                OGS_3GPP_VENDOR_ID,
                OGS_DIAM_GX_REQUIRED_ACCESS_INFO_MS_TIME_ZONE));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_required_access_info_mask(
                OGS_3GPP_VENDOR_ID, -1));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_required_access_info_mask(
                0, OGS_DIAM_GX_REQUIRED_ACCESS_INFO_USER_LOCATION));

    ABTS_INT_EQUAL(tc, 1,
            ogs_diam_gx_is_access_network_info_report(
                OGS_3GPP_VENDOR_ID,
                OGS_DIAM_GX_EVENT_TRIGGER_ACCESS_NETWORK_INFO_REPORT));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_is_access_network_info_report(
                OGS_3GPP_VENDOR_ID, -1));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_is_access_network_info_report(
                0, OGS_DIAM_GX_EVENT_TRIGGER_ACCESS_NETWORK_INFO_REPORT));
}

static void pcc_rule_netloc_event_list(abts_case *tc, void *data)
{
    ogs_diam_gx_message_t *message =
        ogs_calloc(1, sizeof(*message));

    ogs_assert(message);

    /* No trigger list. */
    ABTS_INT_EQUAL(tc, 0, message->event_trigger_present);

    /* Unexpected vendor must not affect the trigger list. */
    ogs_diam_gx_decode_event_trigger(message, 0, 0);
    ABTS_INT_EQUAL(tc, 0, message->event_trigger_present);

    /* Explicit reset. */
    ogs_diam_gx_decode_event_trigger(message, OGS_3GPP_VENDOR_ID,
            OGS_DIAM_GX_EVENT_TRIGGER_NO_EVENT_TRIGGERS);

    ABTS_INT_EQUAL(tc, 1, message->event_trigger_present);
    ABTS_INT_EQUAL(tc, 1, message->event_trigger_reset);
    ABTS_INT_EQUAL(tc, 0, message->event_trigger_invalid);
    ABTS_INT_EQUAL(tc, 0, message->access_network_info_report);

    /* A reset combined with another trigger is invalid. */
    ogs_diam_gx_decode_event_trigger(message, OGS_3GPP_VENDOR_ID, 0);

    ABTS_INT_EQUAL(tc, 1, message->event_trigger_invalid);
    ABTS_INT_EQUAL(tc, 0, message->access_network_info_report);

    ogs_free(message);
}

static void pcc_rule_netloc_event_lifecycle(abts_case *tc, void *data)
{
    ogs_diam_gx_message_t *message =
        ogs_calloc(1, sizeof(*message));

    ogs_assert(message);

    /* Absent list preserves the previous state. */
    ABTS_INT_EQUAL(tc, 1,
            ogs_diam_gx_netloc_event_after_update(true, message));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_event_after_update(false, message));

    /* A replacement list without NetLoc clears the request. */
    message->event_trigger_present = true;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_event_after_update(true, message));

    /* Explicit reset clears pending request metadata. */
    message->event_trigger_reset = true;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_event_after_update(true, message));

    /* Invalid metadata must not preserve an active request. */
    message->event_trigger_invalid = true;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_event_after_update(true, message));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_event_after_update(true, NULL));

    ogs_free(message);
}

static void pcc_rule_netloc_origin(abts_case *tc, void *data)
{
    const char *expected = "pcrf.example.invalid";
    const uint8_t *origin = (const uint8_t *)expected;
    size_t length = strlen(expected);

    ABTS_INT_EQUAL(tc, 1,
            ogs_diam_gx_netloc_origin_matches(
                expected, origin, length));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_origin_matches(
                expected, origin, length - 1));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_origin_matches(
                expected,
                (const uint8_t *)"other.example.invalid",
                strlen("other.example.invalid")));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_origin_matches(
                NULL, origin, length));

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_origin_matches(
                expected, NULL, length));
}

static void pcc_rule_netloc_unsupported(abts_case *tc, void *data)
{
    ogs_diam_gx_message_t *message =
        ogs_calloc(1, sizeof(*message));
    uint32_t features = OGS_DIAM_GX_FEATURE_NETLOC;

    ogs_assert(message);

    message->event_trigger_present = true;
    message->access_network_info_report = true;
    message->session_data.num_of_pcc_rule = 1;

    message->session_data.pcc_rule[0].required_access_info =
        OGS_PCC_ACCESS_INFO_MS_TIME_ZONE;

    /* Synthetic negotiated session with unsupported access. */
    ABTS_INT_EQUAL(tc, 1,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, false, message));

    /* Capability not negotiated. */
    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                0, true, false, message));

    /* Access must be explicitly classified as untrusted WLAN. */
    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, false, false, message));

    /* Mixed requests must not be classified as unsupported. */
    message->session_data.pcc_rule[0].required_access_info |=
        OGS_PCC_ACCESS_INFO_USER_LOCATION;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, false, message));

    message->session_data.pcc_rule[0].required_access_info =
        OGS_PCC_ACCESS_INFO_MS_TIME_ZONE;

    /* Absent trigger list. */
    message->event_trigger_present = false;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, false, message));

    /* Previously active trigger survives an absent list. */
    ABTS_INT_EQUAL(tc, 1,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, true, message));

    /* Explicit reset overrides previously active metadata. */
    message->event_trigger_present = true;
    message->event_trigger_reset = true;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, true, message));

    message->event_trigger_reset = false;

    /* Invalid trigger list. */
    message->event_trigger_present = true;
    message->event_trigger_invalid = true;

    ABTS_INT_EQUAL(tc, 0,
            ogs_diam_gx_netloc_timezone_unsupported(
                features, true, false, message));

    ogs_free(message);
}

static void pcc_rule_remove_access_info(abts_case *tc, void *data)
{
    ogs_pcc_rule_t rules[4] = {0};
    uint8_t mask = OGS_PCC_ACCESS_INFO_USER_LOCATION |
        OGS_PCC_ACCESS_INFO_MS_TIME_ZONE;

    rules[0].type = OGS_PCC_RULE_TYPE_REMOVE;
    rules[0].required_access_info = OGS_PCC_ACCESS_INFO_MS_TIME_ZONE;

    rules[1].type = OGS_PCC_RULE_TYPE_REMOVE;
    rules[2].type = OGS_PCC_RULE_TYPE_REMOVE;
    rules[3].type = OGS_PCC_RULE_TYPE_REMOVE;

    ogs_diam_gx_apply_remove_access_info(&rules[1], 2, mask);

    ABTS_INT_EQUAL(tc, OGS_PCC_ACCESS_INFO_MS_TIME_ZONE,
            rules[0].required_access_info);
    ABTS_INT_EQUAL(tc, mask, rules[1].required_access_info);
    ABTS_INT_EQUAL(tc, mask, rules[2].required_access_info);
    ABTS_INT_EQUAL(tc, 0, rules[3].required_access_info);

    ogs_diam_gx_apply_remove_access_info(&rules[1], 2, 0);

    ABTS_INT_EQUAL(tc, 0, rules[1].required_access_info);
    ABTS_INT_EQUAL(tc, 0, rules[2].required_access_info);
}

static void pcc_rule_access_info_copy(abts_case *tc, void *data)
{
    ogs_pcc_rule_t src = {0}, dst = {0};

    static const uint8_t access_info[] = {
        0,
        OGS_PCC_ACCESS_INFO_USER_LOCATION,
        OGS_PCC_ACCESS_INFO_MS_TIME_ZONE,
        OGS_PCC_ACCESS_INFO_USER_LOCATION |
            OGS_PCC_ACCESS_INFO_MS_TIME_ZONE,
        0,
        OGS_PCC_ACCESS_INFO_USER_LOCATION |
            OGS_PCC_ACCESS_INFO_MS_TIME_ZONE
    };
    size_t i;

    for (i = 0; i < sizeof(access_info) / sizeof(access_info[0]); i++) {
        src.required_access_info = access_info[i];

        OGS_STORE_PCC_RULE(&dst, &src);
        ABTS_INT_EQUAL(tc, src.required_access_info,
                dst.required_access_info);
    }

    OGS_PCC_RULE_FREE(&dst);
    ABTS_INT_EQUAL(tc, 0, dst.required_access_info);
}

abts_suite *test_pcc_rule_config(abts_suite *suite)
{
    suite = ADD_SUITE(suite)

    abts_run_test(suite, pcc_rule_skipped_rule_flows, NULL);
    abts_run_test(suite, pcc_rule_skipped_rule_qos, NULL);
    abts_run_test(suite, pcc_rule_partial_flows, NULL);
    abts_run_test(suite, pcc_rule_access_info_validation, NULL);
    abts_run_test(suite, pcc_rule_netloc_event_list, NULL);
    abts_run_test(suite, pcc_rule_netloc_event_lifecycle, NULL);
    abts_run_test(suite, pcc_rule_netloc_origin, NULL);
    abts_run_test(suite, pcc_rule_netloc_unsupported, NULL);
    abts_run_test(suite, pcc_rule_remove_access_info, NULL);
    abts_run_test(suite, pcc_rule_access_info_copy, NULL);
    abts_run_test(suite, pcc_rule_max_rules, NULL);
    abts_run_test(suite, pcc_rule_too_many_rules, NULL);
    abts_run_test(suite, pcc_rule_max_flows, NULL);
    abts_run_test(suite, pcc_rule_too_many_flows, NULL);

    return suite;
}
