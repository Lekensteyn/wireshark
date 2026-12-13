/* packet-vsock.c
 * Routines for AF_VSOCK dissection
 * Copyright 2016, Gerard Garcia <ggarcia@deic.uab.cat>
 * Copyright 2026, Peter Wu <peter@lekensteyn.nl>
 *
 * Header definition and AF_VSOCK documentation:
 * https://github.com/torvalds/linux/blob/master/include/uapi/linux/vsockmon.h
 * https://www.man7.org/linux/man-pages/man7/vsock.7.html
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * The AF_VSOCK socket allows zero-configuration communication between guests
 * and hypervisors using the standard socket API.
 */

#include <config.h>
#include <epan/packet.h>
#include <epan/proto_data.h>
#include <wsutil/pint.h>
#include <epan/address_types.h>
#include <epan/conversation.h>
#include <epan/conversation_filter.h>
#include <epan/decode_as.h>
#include <epan/follow.h>
#include <epan/to_str.h>
#include <epan/reassemble.h>
#include <wiretap/wtap.h>
#include <wsutil/utf8_entities.h>

void proto_register_vsock(void);
void proto_reg_handoff_vsock(void);

static int vsock_follow_tap;

static int proto_vsock;
static int vsock_address_type = -1;
static dissector_handle_t vsock_handle;
static uint32_t vsock_stream_count;

static dissector_table_t vsock_dissector_table;

/* Generic header related fields */
static int hf_vsock_src_cid;
static int hf_vsock_src_port;
static int hf_vsock_dst_cid;
static int hf_vsock_dst_port;
static int hf_vsock_cid;
static int hf_vsock_port;
static int hf_vsock_op;
static int hf_vsock_t;
static int hf_vsock_t_len;
static int hf_vsock_reserved;
static int hf_vsock_payload;
static int hf_vsock_stream;

/* Virtio related fields */
static int hf_virtio_src_cid;
static int hf_virtio_dst_cid;
static int hf_virtio_src_port;
static int hf_virtio_dst_port;
static int hf_virtio_len;
static int hf_virtio_type;
static int hf_virtio_op;
static int hf_virtio_flags;
static int hf_virtio_buf_alloc;
static int hf_virtio_fwd_cnt;

static int ett_vsock;
static int ett_virtio;

static reassembly_table vsock_payload_reassembly_table;
REASSEMBLE_ITEMS_DEFINE(vsock, "VSOCK payload");

static const value_string af_vsockmon_op_names[] = {
    { 0, "Unknown" },
    { 1, "Connect" },
    { 2, "Disconnect" },
    { 3, "Control" },
    { 4, "Payload" },
    { 0, NULL }
};

enum af_vsockmon_t {
    AF_VSOCK_T_UNKNOWN = 0,
    AF_VSOCK_T_NO_INFO = 1,
    AF_VSOCK_T_VIRTIO = 2
};

static const value_string af_vsockmon_t_names[] = {
    { 0, "Unknown" },
    { 1, "No info" },
    { 2, "Virtio" },
    { 0 , NULL }
};

static const value_string virtio_vsock_type_names[] = {
    { 1, "Stream"},
    { 0, NULL }
};

static const value_string virtio_vsock_op_names[] = {
    { 0, "Invalid" },
    { 1, "Request" },
    { 2, "Response" },
    { 3, "Rst" },
    { 4, "Shutdown" },
    { 5, "RW" },
    { 6, "Credit update" },
    { 7, "Credit response" },
    { 0 , NULL }
};

#define VSOCK_MIN_LENGTH 32

/* 2^64 unsigned int len: 20 digits plus NUL */
#define VSOCK_ADDR_STR_MAX_LEN 21

/* p_get_proto_data identifiers. */
#define VSOCK_PINFO_KEY 0 /* vsock_p_info_t */

/* Per-packet metadata. */
typedef struct {
    uint32_t    srcport, dstport;
    uint32_t    stream;
} vsock_p_info_t;

static vsock_p_info_t *
vsock_get_packet_info(packet_info *pinfo)
{
    return (vsock_p_info_t *)p_get_proto_data(pinfo->pool, pinfo, proto_vsock, VSOCK_PINFO_KEY);
}

static void
vsock_src_prompt(packet_info *pinfo, char *result)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    uint32_t port = vsock_pd ? vsock_pd->srcport : 0;

    snprintf(result, MAX_DECODE_AS_PROMPT_LEN, "source (%u%s)", port, UTF8_RIGHTWARDS_ARROW);
}

static void *
vsock_src_value(packet_info *pinfo)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    // Limitation: privileged port 0 cannot be represented. If necessary, it
    // could be mapped to something like 0xffffffff (VMADDR_PORT_ANY) which is
    // not a valid destination port.
    return vsock_pd ? GUINT_TO_POINTER(vsock_pd->srcport) : NULL;
}

static void
vsock_dst_prompt(packet_info *pinfo, char *result)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    uint32_t port = vsock_pd ? vsock_pd->dstport : 0;

    snprintf(result, MAX_DECODE_AS_PROMPT_LEN, "destination (%s%u)", UTF8_RIGHTWARDS_ARROW, port);
}

static void *
vsock_dst_value(packet_info *pinfo)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    return vsock_pd ? GUINT_TO_POINTER(vsock_pd->dstport) : NULL;
}

static void
vsock_both_prompt(packet_info *pinfo, char *result)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    uint32_t srcport = vsock_pd ? vsock_pd->srcport : 0;
    uint32_t dstport = vsock_pd ? vsock_pd->dstport : 0;
    snprintf(result, MAX_DECODE_AS_PROMPT_LEN, "Both (%u%s%u)", srcport, UTF8_LEFT_RIGHT_ARROW, dstport);
}


typedef struct {
    uint32_t stream;
    streaming_reassembly_info_t *reassembly_info_per_dir[2];
} vsock_stream_info_t;


static bool
vsock_filter_valid(packet_info *pinfo, void *user_data _U_)
{
    return proto_is_frame_protocol(pinfo->layers, "vsock");
}

static char *
vsock_build_filter_by_id(packet_info *pinfo, void *user_data _U_)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    if (vsock_pd) {
        return ws_strdup_printf("vsock.stream eq %d", vsock_pd->stream);
    }
    return NULL;
}


static char *
vsock_follow_conv_filter(epan_dissect_t *edt _U_, packet_info *pinfo,
                         unsigned *stream, unsigned *sub_stream _U_)
{
    vsock_p_info_t *vsock_pd = vsock_get_packet_info(pinfo);
    if (vsock_pd) {
        *stream = vsock_pd->stream;
        return ws_strdup_printf("vsock.stream eq %u", vsock_pd->stream);
    }
    return NULL;
}

static char *
vsock_follow_index_filter(unsigned stream, unsigned sub_stream _U_)
{
    return ws_strdup_printf("vsock.stream eq %u", stream);
}

static char *
vsock_follow_address_filter(address *src_addr, address *dst_addr,
                            int src_port, int dst_port)
{
    char          src_addr_str[VSOCK_ADDR_STR_MAX_LEN];
    char          dst_addr_str[VSOCK_ADDR_STR_MAX_LEN];

    address_to_str_buf(src_addr, src_addr_str, sizeof(src_addr_str));
    address_to_str_buf(dst_addr, dst_addr_str, sizeof(dst_addr_str));

    return ws_strdup_printf("(vsock.src_cid eq %s and vsock.src_port eq %u and "
                     "vsock.dst_cid eq %s and vsock.dst_port eq %u)"
                     " or "
                     "(vsock.src_cid eq %s and vsock.src_port eq %u and "
                     "(vsock.dst_cid eq %s and vsock.dst_port eq %u)",
                     src_addr_str, src_port,
                     dst_addr_str, dst_port,
                     dst_addr_str, dst_port,
                     src_addr_str, src_port);
}

static uint32_t get_vsock_stream_count(void)
{
    return vsock_stream_count;
}

static char *vsock_port_to_display(wmem_allocator_t *allocator, unsigned port)
{
    return wmem_strdup_printf(allocator, "%u", port);
}

static int vsock_addr_to_str(const address* addr, char *buf, int buf_len)
{
    const uint8_t *addrp = (const uint8_t *)addr->data;

    if(pletohu64(&addrp[0])==2){
        (void) g_strlcpy(buf, "host", buf_len);
    } else {
        snprintf(buf, buf_len, "%" PRIu64, pletohu64(&addrp[0]));
    }

    return (int)(strlen(buf)+1);
}

static int vsock_addr_str_len(const address* addr _U_)
{
    return VSOCK_ADDR_STR_MAX_LEN;
}

static void
decode_vsock_payload(tvbuff_t *next_tvb, packet_info *pinfo, proto_tree *vsock_tree, vsock_stream_info_t *vsock_stream)
{
    proto_tree     *tree = proto_tree_get_parent_tree(vsock_tree);
    unsigned        sport = pinfo->srcport, dport = pinfo->destport;
    unsigned        low_port, high_port;
    bool            try_low_port_first;

    dissector_handle_t              handle = NULL;
    streaming_reassembly_info_t    *streaming_reassembly_info = NULL;
    int                             dir;

    if (sport > dport) {
        low_port = dport;
        high_port = sport;
    } else {
        low_port = sport;
        high_port = dport;
    }

    // TODO should conversation dissector be tried first?

    /*
     * Try lower port numbers first, assuming these represent service ports.
     * Only prefer the higher ports if there is no lower port dissector override
     * and the higher port has an override.
     */
    try_low_port_first =
        dissector_is_uint_changed(vsock_dissector_table, low_port) ||
        !dissector_is_uint_changed(vsock_dissector_table, high_port);

    if (try_low_port_first) {
        handle = dissector_get_uint_handle(vsock_dissector_table, low_port);
    }
    if (!handle) {
        handle = dissector_get_uint_handle(vsock_dissector_table, high_port);
    }
    if (!try_low_port_first && !handle) {
        handle = dissector_get_uint_handle(vsock_dissector_table, low_port);
    }
    if (!handle) {
        call_data_dissector(next_tvb, pinfo, tree);
        return;
    }

    // Determine direction for accessing the reassembly stream state, it doesn't
    // have to exactly correspond to client/server roles, as long as it is
    // consistent across dissections.
    if (sport > dport) {
        dir = P2P_DIR_SENT;
    } else if (sport < dport) {
        dir = P2P_DIR_RECV;
    } else {
        dir = cmp_address(&pinfo->src, &pinfo->dst) > 0 ? P2P_DIR_SENT : P2P_DIR_RECV;
    }

    /*
     * Reassembly of VSOCK should be pretty straightforward, assume a
     * bidirectional stream per conversation. No out-of-order segments, no
     * sequence numbers. Using reassemble_streaming_data_and_call_subdissector
     * here for convenience. Known issue: the "segment of a reassembled PDU"
     * info column text is only present on the first segment of the PDU (BoMSP)
     * while it should also be present on the middle segments (MoMSP).
     */

    streaming_reassembly_info = vsock_stream->reassembly_info_per_dir[dir];
    if (!streaming_reassembly_info) {
        streaming_reassembly_info = streaming_reassembly_info_new();
        vsock_stream->reassembly_info_per_dir[dir] = streaming_reassembly_info;
    }

    reassemble_streaming_data_and_call_subdissector(next_tvb, pinfo,
            0, tvb_reported_length(next_tvb),
            vsock_tree, tree,
            vsock_payload_reassembly_table,
            streaming_reassembly_info,
            get_virtual_frame_num64(next_tvb, pinfo, 0),
            handle,
            tree, NULL,
            "VSOCK payload", &vsock_fragment_items, hf_vsock_segment);
}

static int
dissect_vsock(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
        void *data _U_)
{
    proto_item *ti, *virtio_ti, *pi;
    proto_tree *vsock_tree, *virtio_tree;
    vsock_p_info_t *vsock_pd;
    conversation_t *conv;
    vsock_stream_info_t *vsock_stream;

    uint32_t t_len, payload_len, virtio_buf_alloc, op, type,
            virtio_fwd_cnt, virtio_op, virtio_type;
    unsigned payload_offset = 0;
    uint16_t offset = 0;
    char *op_name, *t_name;

    if (tvb_reported_length(tvb) < VSOCK_MIN_LENGTH)
        return 0;

    /* Clear column information before start parsing */
    col_clear(pinfo->cinfo, COL_INFO);

    /* Create top tree */
    ti = proto_tree_add_item(tree, proto_vsock, tvb, 0, -1, ENC_NA);
    vsock_tree = proto_item_add_subtree(ti, ett_vsock);

    /* Parse generic header part */
    proto_tree_add_item(vsock_tree, hf_vsock_src_cid, tvb, offset, 8, ENC_LITTLE_ENDIAN);
    set_address_tvb(&pinfo->src, vsock_address_type, 8, tvb, offset);
    offset += 8;

    proto_tree_add_item(vsock_tree, hf_vsock_dst_cid, tvb, offset, 8, ENC_LITTLE_ENDIAN);
    set_address_tvb(&pinfo->dst, vsock_address_type, 8, tvb, offset);
    offset += 8;

    proto_tree_add_item_ret_uint(vsock_tree, hf_vsock_src_port, tvb, offset, 4, ENC_LITTLE_ENDIAN, &pinfo->srcport);
    offset += 4;

    proto_tree_add_item_ret_uint(vsock_tree, hf_vsock_dst_port, tvb, offset, 4, ENC_LITTLE_ENDIAN, &pinfo->destport);
    offset += 4;

    pi = proto_tree_add_item(vsock_tree, hf_vsock_cid, tvb, offset - 24, 8, ENC_LITTLE_ENDIAN);
    proto_item_set_hidden(pi);
    pi = proto_tree_add_item(vsock_tree, hf_vsock_cid, tvb, offset - 16, 8, ENC_LITTLE_ENDIAN);
    proto_item_set_hidden(pi);
    pi = proto_tree_add_item(vsock_tree, hf_vsock_port, tvb, offset - 8, 4, ENC_LITTLE_ENDIAN);
    proto_item_set_hidden(pi);
    pi = proto_tree_add_item(vsock_tree, hf_vsock_port, tvb, offset - 4, 4, ENC_LITTLE_ENDIAN);
    proto_item_set_hidden(pi);

    proto_tree_add_item_ret_uint(vsock_tree, hf_vsock_op, tvb, offset, 2, ENC_LITTLE_ENDIAN, &op);
    offset += 2;

    proto_tree_add_item_ret_uint(vsock_tree, hf_vsock_t, tvb, offset, 2, ENC_LITTLE_ENDIAN, &type);
    offset += 2;

    proto_tree_add_item_ret_uint(vsock_tree, hf_vsock_t_len, tvb, offset, 2, ENC_LITTLE_ENDIAN, &t_len);
    offset += 2;

    proto_tree_add_item(vsock_tree, hf_vsock_reserved, tvb, offset, 2, ENC_NA);
    offset += 2;

    payload_offset = offset + t_len;

    op_name = val_to_str(pinfo->pool, op, af_vsockmon_op_names, "Unknown (%d)");
    t_name = val_to_str(pinfo->pool, type, af_vsockmon_t_names, "Unknown (%d)");
    /* Append summary information to top tree */
    proto_item_append_text(ti, ", Op: %s, Transport: %s", op_name, t_name);

    /* Fill columns */
    col_add_fstr(pinfo->cinfo, COL_INFO, "[%s] %s", op_name, t_name);
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "vSocket");

    /* Store ports for Decode As */
    vsock_pd = wmem_new0(pinfo->pool, vsock_p_info_t);
    vsock_pd->srcport = pinfo->srcport;
    vsock_pd->dstport = pinfo->destport;
    p_add_proto_data(pinfo->pool, pinfo, proto_vsock, VSOCK_PINFO_KEY, vsock_pd);

    /* Create subtree if there is transport information */
    switch (type) {
        case AF_VSOCK_T_UNKNOWN:
        case AF_VSOCK_T_NO_INFO:
            break;
        case AF_VSOCK_T_VIRTIO:
            virtio_tree = proto_tree_add_subtree(vsock_tree, tvb, offset, 44, ett_virtio, &virtio_ti, "Virtio transport header");

            proto_tree_add_item(virtio_tree, hf_virtio_src_cid, tvb, offset, 8, ENC_LITTLE_ENDIAN);
            offset += 8;
            proto_tree_add_item(virtio_tree, hf_virtio_dst_cid, tvb, offset, 8, ENC_LITTLE_ENDIAN);
            offset += 8;
            proto_tree_add_item(virtio_tree, hf_virtio_src_port, tvb, offset, 4, ENC_LITTLE_ENDIAN);
            offset += 4;
            proto_tree_add_item(virtio_tree, hf_virtio_dst_port, tvb, offset, 4, ENC_LITTLE_ENDIAN);
            offset += 4;
            proto_tree_add_item(virtio_tree, hf_virtio_len, tvb, offset, 4, ENC_LITTLE_ENDIAN);
            offset += 4;

            proto_tree_add_item_ret_uint(virtio_tree, hf_virtio_type, tvb, offset, 2, ENC_LITTLE_ENDIAN, &virtio_type);
            offset += 2;

            proto_tree_add_item_ret_uint(virtio_tree, hf_virtio_op, tvb, offset, 2, ENC_LITTLE_ENDIAN, &virtio_op);
            offset += 2;

            proto_tree_add_item(virtio_tree, hf_virtio_flags, tvb, offset, 4, ENC_LITTLE_ENDIAN);
            offset += 4;

            proto_tree_add_item_ret_uint(virtio_tree, hf_virtio_buf_alloc, tvb, offset, 4, ENC_LITTLE_ENDIAN, &virtio_buf_alloc);
            offset += 4;

            proto_tree_add_item_ret_uint(virtio_tree, hf_virtio_fwd_cnt, tvb, offset, 4, ENC_LITTLE_ENDIAN, &virtio_fwd_cnt);
            /*offset += 4;*/

            /* Append virtio information */
            col_append_fstr(pinfo->cinfo, COL_INFO, ": %s, Op: %s, Buf alloc: %u, Fwd cnt: %u",
                    val_to_str(pinfo->pool, virtio_type, virtio_vsock_type_names, "Unknown (%d)"),
                    val_to_str(pinfo->pool, virtio_op, virtio_vsock_op_names, "Unknown (%d)"),
                    virtio_buf_alloc, virtio_fwd_cnt);
            break;
    }

    // TODO detect port reuse by recognizing virtio Connect operations.
    conv = find_or_create_conversation(pinfo);
    vsock_stream = (vsock_stream_info_t *)conversation_get_proto_data(conv, proto_vsock);
    if (!vsock_stream) {
        vsock_stream = wmem_new0(wmem_file_scope(), vsock_stream_info_t);
        vsock_stream->stream = vsock_stream_count++;
        conversation_add_proto_data(conv, proto_vsock, vsock_stream);
    }

    // Save stream number in per-packet metadata for faster lookups.
    vsock_pd->stream = vsock_stream->stream;

    pi = proto_tree_add_uint(vsock_tree, hf_vsock_stream, tvb, offset, 0, vsock_stream->stream);
    proto_item_set_generated(pi);

    /* Append payload */
    payload_len = tvb_reported_length_remaining(tvb, payload_offset);
    if (payload_len) {
        proto_tree_add_bytes_format(vsock_tree, hf_vsock_payload, tvb, payload_offset, payload_len,
                NULL, "Payload (%uB)", payload_len);

        tvbuff_t *next_tvb = tvb_new_subset_remaining(tvb, payload_offset);

        if (have_tap_listener(vsock_follow_tap)) {
            follow_stream_tap_data_t *follow_data = wmem_new0(pinfo->pool, follow_stream_tap_data_t);
            follow_data->tvb = next_tvb;
            follow_data->stream_id = vsock_stream->stream;
            follow_data->substream_id = SUBSTREAM_UNUSED;
            copy_address_shallow(&follow_data->src, &pinfo->src);
            copy_address_shallow(&follow_data->dst, &pinfo->dst);
            follow_data->ptype = vsock_address_type;
            follow_data->srcport = pinfo->srcport;
            follow_data->destport = pinfo->destport;

            tap_queue_packet(vsock_follow_tap, pinfo, follow_data);
        }

        decode_vsock_payload(next_tvb, pinfo, vsock_tree, vsock_stream);
    }

    return tvb_reported_length(tvb);
}

static void
vsock_init(void)
{
    vsock_stream_count = 0;
}

void
proto_register_vsock(void)
{
    static hf_register_info hf[] = {
        { &hf_vsock_src_cid,
            {"Source CID", "vsock.src_cid", FT_UINT64, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_dst_cid,
            {"Destination CID", "vsock.dst_cid", FT_UINT64, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_cid,
            {"Source or Destination CID", "vsock.cid", FT_UINT64, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_src_port,
            {"Source Port", "vsock.src_port", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_dst_port,
            {"Destination Port", "vsock.dst_port", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_port,
            {"Source or Destination Port", "vsock.port", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_op,
            {"Operation", "vsock.op", FT_UINT16, BASE_DEC, VALS(af_vsockmon_op_names),
                0x0, NULL, HFILL }},
        { &hf_vsock_t,
            {"Transport", "vsock.trans", FT_UINT16, BASE_DEC, VALS(af_vsockmon_t_names),
                0x0, NULL, HFILL }},
        { &hf_vsock_t_len,
            {"Transport length", "vsock.trans_len", FT_UINT16, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_reserved,
            {"Reserved", "vsock.reserved", FT_BYTES, BASE_NONE, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_payload,
            { "Payload", "vsock.payload", FT_BYTES, BASE_NONE, NULL,
                0x0, NULL, HFILL }},
        { &hf_vsock_stream,
            { "Stream index", "vsock.stream", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_src_cid,
            {"Source cid", "vsock.virtio.src_cid", FT_UINT64, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_dst_cid,
            {"Destination cid", "vsock.virtio.dst_cid", FT_UINT64, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_src_port,
            {"Source port", "vsock.virtio.src_prot", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_dst_port,
            {"Destination port", "vsock.virtio.dst_prot", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_len,
            {"Length", "vsock.virtio.len", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_type,
            {"Type", "vsock.virtio.type", FT_UINT16, BASE_DEC, VALS(virtio_vsock_type_names),
                0x0, NULL, HFILL }},
        { &hf_virtio_op,
            {"Operation", "vsock.virtio.op", FT_UINT16, BASE_DEC, VALS(virtio_vsock_op_names),
                0x0, NULL, HFILL }},
        { &hf_virtio_flags,
            {"Flags", "vsock.virtio.flags", FT_UINT32, BASE_HEX, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_buf_alloc,
            {"Buf alloc", "vsock.virtio.buf_alloc", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},
        { &hf_virtio_fwd_cnt,
            {"Fwd cnt", "vsock.virtio.fwd_cnt", FT_UINT32, BASE_DEC, NULL,
                0x0, NULL, HFILL }},

        REASSEMBLE_INIT_HF_ITEMS(vsock, "VSOCK payload", "vsock"),
    };
    static int *ett[] = {
        &ett_vsock,
        &ett_virtio,

        REASSEMBLE_INIT_ETT_ITEMS(vsock),
    };

    static build_valid_func vsock_da_src_values[1] = {vsock_src_value};
    static build_valid_func vsock_da_dst_values[1] = {vsock_dst_value};
    static build_valid_func vsock_da_both_values[2] = {vsock_src_value, vsock_dst_value};
    static decode_as_value_t vsock_da_values[3] = {{vsock_src_prompt, 1, vsock_da_src_values}, {vsock_dst_prompt, 1, vsock_da_dst_values}, {vsock_both_prompt, 2, vsock_da_both_values}};
    static decode_as_t vsock_da = {"vsock", "vsock.port", 3, 2, vsock_da_values, "VSOCK", "port(s) as",
                                 decode_as_default_populate_list, decode_as_default_reset, decode_as_default_change, NULL, NULL, NULL };

    vsock_address_type = address_type_dissector_register("AT_VSOCK", "vSocket Address",
            vsock_addr_to_str, vsock_addr_str_len, NULL, NULL, NULL, NULL, NULL);

    proto_vsock = proto_register_protocol("vSocket", "vsock", "vsock");
    proto_register_field_array(proto_vsock, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    vsock_handle = register_dissector("vsock", dissect_vsock, proto_vsock);

    vsock_dissector_table = register_dissector_table("vsock.port", "VSOCK port", proto_vsock, FT_UINT32, BASE_DEC);
    register_decode_as(&vsock_da);

    register_init_routine(vsock_init);
    register_conversation_filter("vsock", "VSOCK", vsock_filter_valid, vsock_build_filter_by_id, NULL);
    register_follow_stream(proto_vsock, "vsock_follow", vsock_follow_conv_filter, vsock_follow_index_filter, vsock_follow_address_filter,
                            vsock_port_to_display, follow_stream_tap_listener, get_vsock_stream_count, NULL);
    vsock_follow_tap = register_tap("vsock_follow");
    reassembly_table_register(&vsock_payload_reassembly_table,
                              &addresses_ports_reassembly_table_functions);
}

void
proto_reg_handoff_vsock(void)
{
    dissector_add_uint("wtap_encap", WTAP_ENCAP_VSOCK, vsock_handle);
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
