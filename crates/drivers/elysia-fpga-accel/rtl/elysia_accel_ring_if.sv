// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room synthesizable 64-byte (512-bit) descriptor ring interface with
// fail-closed poison latching and watchdog timeout (`DAB-1435`).

`default_nettype none

module elysia_accel_ring_if #(
    parameter logic [31:0] EXPECTED_MAGIC = 32'h0000_0000,
    parameter int unsigned WATCHDOG_CYCLES = 100_000
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         decoupled,
    input  wire         sub_valid,
    output wire         sub_ready,
    input  wire [511:0] sub_desc,
    output logic        core_start,
    output logic [511:0] core_desc,
    input  wire         core_done,
    input  wire         core_err,
    output logic        cpl_valid,
    output logic [31:0] cpl_seq_id,
    output logic [31:0] cpl_status,
    output logic        poison_latched
);
    localparam logic [31:0] POISON_U32 = 32'hFFFF_FFFF;

    logic [31:0] active_seq;
    logic [31:0] wd_cnt;
    logic        busy;

    wire [31:0] desc_magic = sub_desc[31:0];
    wire [31:0] desc_seq   = sub_desc[127:96];
    wire        magic_ok   = (desc_magic == EXPECTED_MAGIC);

    assign sub_ready = (!busy) && (!poison_latched) && (!decoupled);

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy           <= 1'b0;
            core_start     <= 1'b0;
            core_desc      <= 512'd0;
            active_seq     <= 32'd0;
            wd_cnt         <= 32'd0;
            cpl_valid      <= 1'b0;
            cpl_seq_id     <= 32'd0;
            cpl_status     <= 32'd0;
            poison_latched <= 1'b0;
        end else begin
            core_start <= 1'b0;
            cpl_valid  <= 1'b0;

            if (decoupled) begin
                busy           <= 1'b0;
                poison_latched <= 1'b1;
                if (busy) begin
                    cpl_valid  <= 1'b1;
                    cpl_seq_id <= active_seq;
                    cpl_status <= POISON_U32;
                end
            end else if (!busy && sub_valid && !poison_latched) begin
                if (magic_ok) begin
                    busy       <= 1'b1;
                    core_start <= 1'b1;
                    core_desc  <= sub_desc;
                    active_seq <= desc_seq;
                    wd_cnt     <= 32'd0;
                end else begin
                    cpl_valid  <= 1'b1;
                    cpl_seq_id <= desc_seq;
                    cpl_status <= 32'h0000_0001;
                end
            end else if (busy) begin
                if (core_done) begin
                    busy       <= 1'b0;
                    cpl_valid  <= 1'b1;
                    cpl_seq_id <= active_seq;
                    cpl_status <= core_err ? 32'h0000_0002 : 32'h0000_0000;
                end else if (wd_cnt >= WATCHDOG_CYCLES) begin
                    busy           <= 1'b0;
                    poison_latched <= 1'b1;
                    cpl_valid      <= 1'b1;
                    cpl_seq_id     <= active_seq;
                    cpl_status     <= POISON_U32;
                end else begin
                    wd_cnt <= wd_cnt + 32'd1;
                end
            end
        end
    end
endmodule

`default_nettype wire
