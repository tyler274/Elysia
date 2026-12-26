// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room synthesizable AV1/HEVC codec descriptor shell ("AVHE", 0x4156_4845).

`default_nettype none

module elysia_av1_hevc_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         decoupled,
    input  wire         sub_valid,
    output wire         sub_ready,
    input  wire [511:0] sub_desc,
    output wire         cpl_valid,
    output wire [31:0]  cpl_seq_id,
    output wire [31:0]  cpl_status,
    output wire         poison_latched,
    output logic [7:0]  active_codec,
    output logic [15:0] active_width,
    output logic [15:0] active_height
);
    localparam logic [31:0] VIDEO_DESC_MAGIC = 32'h4156_4845;

    logic         core_start;
    logic [511:0] core_desc;
    logic         core_done;
    logic         core_err;

    elysia_accel_ring_if #(
        .EXPECTED_MAGIC(VIDEO_DESC_MAGIC)
    ) u_ring (
        .clk(clk),
        .rst_n(rst_n),
        .decoupled(decoupled),
        .sub_valid(sub_valid),
        .sub_ready(sub_ready),
        .sub_desc(sub_desc),
        .core_start(core_start),
        .core_desc(core_desc),
        .core_done(core_done),
        .core_err(core_err),
        .cpl_valid(cpl_valid),
        .cpl_seq_id(cpl_seq_id),
        .cpl_status(cpl_status),
        .poison_latched(poison_latched)
    );

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            core_done     <= 1'b0;
            core_err      <= 1'b0;
            active_codec  <= 8'd0;
            active_width  <= 16'd0;
            active_height <= 16'd0;
        end else begin
            core_done <= 1'b0;
            if (core_start) begin
                active_codec  <= core_desc[47:40];
                active_width  <= core_desc[79:64];
                active_height <= core_desc[95:80];
                // Enforce AV1(1)/HEVC(2) and even dimensions [16..8192].
                core_err <= !((core_desc[47:40] == 8'd1 || core_desc[47:40] == 8'd2)
                    && (core_desc[79:64] >= 16'd16 && core_desc[79:64] <= 16'd8192 && !core_desc[64])
                    && (core_desc[95:80] >= 16'd16 && core_desc[95:80] <= 16'd8192 && !core_desc[80]));
                core_done <= 1'b1;
            end
        end
    end
endmodule

`default_nettype wire
