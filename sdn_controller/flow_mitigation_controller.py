import csv
import os
import time
from datetime import datetime

try:
    from ryu.app.simple_switch_13 import SimpleSwitch13  # type: ignore
    from ryu.controller import ofp_event  # type: ignore
    from ryu.controller.handler import (  # type: ignore
        MAIN_DISPATCHER,
        DEAD_DISPATCHER,
        set_ev_cls,
    )
    from ryu.lib import hub  # type: ignore
except ImportError:
    # Fallback placeholders for static code analysis / Windows IDE
    SimpleSwitch13 = object  # type: ignore
    ofp_event = None  # type: ignore
    MAIN_DISPATCHER = None  # type: ignore
    DEAD_DISPATCHER = None  # type: ignore
    def set_ev_cls(*args, **kwargs):  # type: ignore
        return lambda f: f
    hub = None  # type: ignore

# ==============================================================================
# CONFIGURATION & THRESHOLDS (SLIDE 2 ARCHITECTURE)
# ==============================================================================
CSV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "flow_statistics_mitigation.csv")

# Thresholds for Verification & Mitigation:
SUSPICIOUS_PACKET_RATE = 2000.0  # pkt/s
TIME_WINDOW_CONFIRM_COUNT = 2

# ระยะเวลาบล็อกชั่วคราว (วินาที)
BLOCK_IDLE_TIMEOUT = 30
BLOCK_HARD_TIMEOUT = 60

FIELDS = [
    "timestamp",
    "switch_id",
    "flow_id",
    "in_port",
    "src_mac",
    "dst_mac",
    "packet_count",
    "byte_count",
    "packet_rate",
    "byte_rate",
    "status",
    "mitigation_action",
    "controller_latency_ms",
    "switch_install_latency_ms",
]


class FlowMitigationController(SimpleSwitch13):
    """
    Automatic DDoS Detection & Mitigation Controller on SDN (OpenFlow 1.3)
    Includes High-Precision Mitigation Latency Measurement (OpenFlow Barrier).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.datapaths = {}
        self.previous_stats = {}

        # ติดตามประวัติความน่าสงสัยของแต่ละ Flow (Time-window verification)
        self.suspicious_counter = {}
        self.blocked_flows = set()

        # สำหรับจับเวลา Mitigation Latency
        self.pending_mitigations = {}

        # สร้าง header ไฟล์ CSV
        if not os.path.exists(CSV_FILE):
            with open(CSV_FILE, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=FIELDS)
                writer.writeheader()

        self.monitor_thread = hub.spawn(self.monitor)
        self.logger.info("=" * 70)
        self.logger.info("DDoS Mitigation Controller with Latency Measurement Started")
        self.logger.info("CSV Logging: %s", CSV_FILE)
        self.logger.info("=" * 70)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.logger.info("Switch connected: %s", dp.id)
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self.logger.info("Switch disconnected: %s", dp.id)

    def monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                req = parser.OFPFlowStatsRequest(dp)
                dp.send_msg(req)
            hub.sleep(5)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        dp = ev.msg.datapath
        now = time.monotonic()
        rows = []

        for stat in ev.msg.body:
            # ข้าม default table-miss flow (priority 0) และ drop rules (priority 100)
            if stat.priority in (0, 100):
                continue

            match = stat.match
            in_port = match.get("in_port", "")
            src_mac = match.get("eth_src", "")
            dst_mac = match.get("eth_dst", "")

            flow_id = f"{in_port}_{src_mac}_{dst_mac}_{stat.priority}"
            key = (dp.id, flow_id)

            packets = stat.packet_count
            bytes_count = stat.byte_count

            previous = self.previous_stats.get(key)
            delta_time = 0
            packet_rate = 0.0
            byte_rate = 0.0

            if previous is not None:
                old_packets, old_bytes, old_time = previous
                delta_time = now - old_time

                if delta_time > 0 and packets >= old_packets and bytes_count >= old_bytes:
                    delta_packets = packets - old_packets
                    delta_bytes = bytes_count - old_bytes
                    packet_rate = delta_packets / delta_time
                    byte_rate = delta_bytes / delta_time

            self.previous_stats[key] = (packets, bytes_count, now)

            # ==============================================================
            # VERIFICATION & MITIGATION LOGIC (SLIDE 2)
            # ==============================================================
            status = "BENIGN"
            action = "FORWARD (Normal)"
            ctrl_latency = 0.0

            if packet_rate > SUSPICIOUS_PACKET_RATE:
                # เพิ่มคะแนนความน่าสงสัยตาม Time-window
                self.suspicious_counter[key] = self.suspicious_counter.get(key, 0) + 1
                curr_count = self.suspicious_counter[key]

                if curr_count >= TIME_WINDOW_CONFIRM_COUNT:
                    status = "CONFIRMED_DDOS"
                    action = "BLOCK (Drop Flow Mod)"

                    # สั่งติดตั้ง Drop Rule พร้อมจับเวลา Mitigation Latency
                    if key not in self.blocked_flows:
                        t_detect = time.perf_counter()
                        ctrl_latency = self.block_flow(dp, in_port, src_mac, dst_mac, t_detect)
                        self.blocked_flows.add(key)
                        self.logger.warning(
                            "🚨 [MITIGATION] DDoS Confirmed! BLOCKED Flow=%s on Switch %s | Controller Latency: %.4f ms",
                            flow_id, dp.id, ctrl_latency
                        )
                else:
                    status = "SUSPICIOUS (Verification Pending)"
                    action = "RATE_LIMIT / MONITOR"
                    self.logger.info(
                        "⚠️ [VERIFICATION] Suspicious Flow detected (Window %d/%d): Flow=%s (Rate=%.2f pkt/s)",
                        curr_count, TIME_WINDOW_CONFIRM_COUNT, flow_id, packet_rate
                    )
            else:
                # หากทราฟฟิกลดลงสู่ระดับปกติ ให้รีเซ็ตความน่าสงสัย (ป้องกัน False Positive)
                if key in self.suspicious_counter:
                    self.suspicious_counter[key] = 0
                if key in self.blocked_flows:
                    self.blocked_flows.remove(key)

            row = {
                "timestamp": datetime.now().isoformat(),
                "switch_id": dp.id,
                "flow_id": flow_id,
                "in_port": in_port,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "packet_count": packets,
                "byte_count": bytes_count,
                "packet_rate": round(packet_rate, 2),
                "byte_rate": round(byte_rate, 2),
                "status": status,
                "mitigation_action": action,
                "controller_latency_ms": round(ctrl_latency, 4) if ctrl_latency > 0 else "-",
                "switch_install_latency_ms": "-",  # จะอัปเดตเมื่อได้รับ Barrier Reply
            }
            rows.append(row)

            if status != "BENIGN":
                self.logger.info(
                    "Flow=%s | Rate=%.2f pkt/s | Status=%s | Action=%s",
                    flow_id, packet_rate, status, action
                )

        if rows:
            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=FIELDS)
                writer.writerows(rows)

    def block_flow(self, datapath, in_port, src_mac, dst_mac, t_detect):
        """
        ติดตั้ง OpenFlow 1.3 Flow Mod สั่ง DROP พร้อมส่ง Barrier Request เพื่อวัด Latency
        """
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_kwargs = {}
        if in_port:
            match_kwargs["in_port"] = int(in_port)
        if src_mac:
            match_kwargs["eth_src"] = src_mac
        if dst_mac:
            match_kwargs["eth_dst"] = dst_mac

        match = parser.OFPMatch(**match_kwargs)
        # instructions ว่างเปล่า = OpenFlow 1.3 DROP action
        instructions = []

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=100,  # สูงกว่า normal forwarding flow
            match=match,
            instructions=instructions,
            idle_timeout=BLOCK_IDLE_TIMEOUT,
            hard_timeout=BLOCK_HARD_TIMEOUT,
        )
        datapath.send_msg(mod)
        t_mod_sent = time.perf_counter()

        # ส่ง Barrier Request ทันทีเพื่อวัดเวลาจนกว่า Switch จะติดตั้ง Rule เสร็จในเคอร์เนล
        barrier_req = parser.OFPBarrierRequest(datapath)
        datapath.send_msg(barrier_req)

        ctrl_latency_ms = (t_mod_sent - t_detect) * 1000.0
        self.pending_mitigations[datapath.id] = (t_detect, ctrl_latency_ms)

        return ctrl_latency_ms

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev):
        """
        เรียกเมื่อ OpenFlow Switch ติดตั้ง Flow Rule ลง Flow Table สำเร็จเรียบร้อย
        """
        t_barrier_received = time.perf_counter()
        dp = ev.msg.datapath

        if dp.id in self.pending_mitigations:
            t_detect, ctrl_latency_ms = self.pending_mitigations.pop(dp.id)
            total_mitigation_latency_ms = (t_barrier_received - t_detect) * 1000.0

            self.logger.warning("=" * 65)
            self.logger.warning("⏱️  [MITIGATION LATENCY BENCHMARK RESULT]")
            self.logger.warning("   • Detection -> FlowMod Sent (Controller Latency) : %.4f ms", ctrl_latency_ms)
            self.logger.warning("   • FlowMod Sent -> Rule Installed (Switch Latency) : %.4f ms", total_mitigation_latency_ms - ctrl_latency_ms)
            self.logger.warning("   ★ TOTAL MITIGATION LATENCY (End-to-End)         : %.4f ms", total_mitigation_latency_ms)
            self.logger.warning("=" * 65)
