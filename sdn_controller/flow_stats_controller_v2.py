
import csv
import os
import time
from datetime import datetime

from ryu.app.simple_switch_13 import SimpleSwitch13
from ryu.controller import ofp_event
from ryu.controller.handler import (
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub


CSV_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "flow_statistics.csv",
)

FIELDS = [
    "timestamp",
    "switch_id",
    "flow_id",
    "in_port",
    "src_mac",
    "dst_mac",
    "packet_count",
    "byte_count",
    "duration_sec",
    "delta_packets",
    "delta_bytes",
    "delta_time",
    "packet_rate",
    "byte_rate",
]


class FlowStatsController(SimpleSwitch13):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.datapaths = {}
        self.previous_stats = {}

        if not os.path.exists(CSV_FILE):
            with open(CSV_FILE, "w", newline="") as f:
                writer = csv.DictWriter(
                    f, fieldnames=FIELDS
                )
                writer.writeheader()

        self.monitor_thread = hub.spawn(self.monitor)

        self.logger.info("CSV output: %s", CSV_FILE)

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def state_change_handler(self, ev):
        dp = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.logger.info(
                "Switch connected: %s", dp.id
            )

        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self.logger.info(
                "Switch disconnected: %s", dp.id
            )

    def monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                req = parser.OFPFlowStatsRequest(dp)
                dp.send_msg(req)

            hub.sleep(5)

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )
    def flow_stats_reply_handler(self, ev):
        dp = ev.msg.datapath
        now = time.monotonic()

        rows = []

        for stat in ev.msg.body:

            if stat.priority == 0:
                continue

            match = stat.match

            in_port = match.get("in_port", "")
            src_mac = match.get("eth_src", "")
            dst_mac = match.get("eth_dst", "")

            flow_id = (
                f"{in_port}_{src_mac}_{dst_mac}"
                f"_{stat.priority}"
            )

            key = (dp.id, flow_id)

            packets = stat.packet_count
            bytes_count = stat.byte_count

            previous = self.previous_stats.get(key)

            delta_packets = 0
            delta_bytes = 0
            delta_time = 0
            packet_rate = 0
            byte_rate = 0

            if previous is not None:
                old_packets, old_bytes, old_time = previous

                delta_time = now - old_time

                # Handle counter resets / flow replacement
                if (
                    delta_time > 0
                    and packets >= old_packets
                    and bytes_count >= old_bytes
                ):
                    delta_packets = packets - old_packets
                    delta_bytes = bytes_count - old_bytes

                    packet_rate = (
                        delta_packets / delta_time
                    )
                    byte_rate = (
                        delta_bytes / delta_time
                    )

            self.previous_stats[key] = (
                packets, bytes_count, now
            )

            row = {
                "timestamp": datetime.now().isoformat(),
                "switch_id": dp.id,
                "flow_id": flow_id,
                "in_port": in_port,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "packet_count": packets,
                "byte_count": bytes_count,
                "duration_sec": stat.duration_sec,
                "delta_packets": delta_packets,
                "delta_bytes": delta_bytes,
                "delta_time": round(delta_time, 3),
                "packet_rate": round(packet_rate, 3),
                "byte_rate": round(byte_rate, 3),
            }

            rows.append(row)

            self.logger.info(
                "Flow=%s Packets=%s "
                "PacketRate=%.2f pkt/s "
                "ByteRate=%.2f B/s",
                flow_id,
                packets,
                packet_rate,
                byte_rate,
            )

        if rows:
            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.DictWriter(
                    f, fieldnames=FIELDS
                )
                writer.writerows(rows)
