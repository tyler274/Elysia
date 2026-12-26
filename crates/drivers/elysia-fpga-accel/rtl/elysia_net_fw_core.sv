// SPDX-License-Identifier: MIT OR Apache-2.0
// Clean-room synthesizable wire-rate firewall offload shell ("NFW1", 0x4E46_5731).

`default_nettype none

module elysia_net_fw_core (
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
    output logic [31:0] last_rule_id,
    output logic [7:0]  last_action
);
    localparam logic [31:0] FW_DESC_MAGIC = 32'h4E46_5731;

    logic         core_start;
    logic [511:0] core_desc;
    logic         core_done;
    logic         core_err;

    elysia_accel_ring_if #(
        .EXPECTED_MAGIC(FW_DESC_MAGIC)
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
            core_done    <= 1'b0;
            core_err     <= 1'b0;
            last_rule_id <= 32'd0;
            last_action  <= 8'd0;
        end else begin
            core_done <= 1'b0;
            if (core_start) begin
                last_rule_id <= core_desc[95:64];
                last_action  <= core_desc[55:48];
                core_err <= (core_desc[63:56] > 8'd32)
                    || (core_desc[199:192] > 8'd32)
                    || (core_desc[127:112] > 16'd4095);
                core_done <= 1'b1;
            end
        end
    end
endmodule

`default_nettype wire
