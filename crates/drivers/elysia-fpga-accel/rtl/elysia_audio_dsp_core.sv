// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room synthesizable AI audio / Voicebox DSP shell ("AUD1", 0x4155_4431).

`default_nettype none

module elysia_audio_dsp_core (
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
    output logic [7:0]  active_op,
    output logic [7:0]  active_channels
);
    localparam logic [31:0] AUDIO_DESC_MAGIC = 32'h4155_4431;

    logic         core_start;
    logic [511:0] core_desc;
    logic         core_done;
    logic         core_err;

    elysia_accel_ring_if #(
        .EXPECTED_MAGIC(AUDIO_DESC_MAGIC)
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
            core_done       <= 1'b0;
            core_err        <= 1'b0;
            active_op       <= 8'd0;
            active_channels <= 8'd0;
        end else begin
            core_done <= 1'b0;
            if (core_start) begin
                active_op       <= core_desc[47:40];
                active_channels <= core_desc[55:48];
                core_err <= (core_desc[55:48] == 8'd0 || core_desc[55:48] > 8'd8)
                    || (core_desc[47:40] == 8'd0 || core_desc[47:40] > 8'd5);
                core_done <= 1'b1;
            end
        end
    end
endmodule

`default_nettype wire
