import sys
from pathlib import Path
import pandas as pd

# ตำแหน่งโฟลเดอร์โปรเจกต์หลัก
PROJECT = Path(__file__).resolve().parent.parent
SDN_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(PROJECT / "ml_pipeline"))

import predict_ddos

predict_ddos.MODEL_PATH = str(PROJECT / "models" / "dnn_ddos_model.pt")
predict_ddos.SCALER_PATH = str(PROJECT / "data" / "processed" / "scaler.pkl")
predict_ddos.FEATURE_PATH = str(
    PROJECT / "data" / "processed" / "feature_columns.json"
)

# โหลดโมเดลเดิม
model, scaler, features = predict_ddos.load_inference_components()

# โหลดข้อมูล CSV (ถ้ามีการส่งชื่อไฟล์มาให้ใช้ไฟล์นั้น ถ้าไม่ให้ใช้ค่าเริ่มต้น)
csv_file = sys.argv[1] if len(sys.argv) > 1 else str(SDN_DIR / "sample_data" / "flow_features_v3.csv")
print(f"Reading flows from: {csv_file}")
df = pd.read_csv(csv_file)

print("DNN model loaded successfully!")
print("Total flows:", len(df))
print("Model features:", len(features))

# ==============================================================================
# VERIFICATION LAYER & MITIGATION DECISION (ตามสถาปัตยกรรม Slide 2)
# ==============================================================================
# 1. Packet Threshold: กรอง TCP Short Connections (แก้ปัญหา Slide 10: 8 packets/flow)
MIN_PACKETS_THRESHOLD = 15

# 2. Probability Tiers:
PROB_SUSPICIOUS_THRESHOLD = 0.60
PROB_ATTACK_THRESHOLD = 0.95

# ทำนายทีละ Flow พร้อมกลไก Verification
print("\n" + "=" * 70)
print("INFERENCE WITH VERIFICATION & MITIGATION (SLIDE 2 ARCHITECTURE)")
print("=" * 70)

for i, row in df.iterrows():
    raw_features = row[features].to_dict()

    # ดึงจำนวนแพ็กเก็ตของ Flow
    fwd_pkts = row.get("Total Fwd Packets", 0)
    bwd_pkts = row.get("Total Backward Packets", 0)
    total_pkts = fwd_pkts + bwd_pkts

    # 1. ทำนายด้วยฟีเจอร์เดิม
    result_raw = predict_ddos.predict_ddos(
        raw_features, model, scaler, features
    )
    prob_raw = result_raw["ddos_probability"]

    # 2. ทดสอบแบบ Inbound Neutralized + Outlier Clamping (แก้ Slide 11)
    raw_features_no_inbound = raw_features.copy()
    if "Inbound" in raw_features_no_inbound:
        raw_features_no_inbound["Inbound"] = 0.0

    df_single = pd.DataFrame([{n: raw_features_no_inbound[n] for n in features}]).apply(pd.to_numeric)
    import numpy as np
    import torch
    scaled_clipped = np.clip(scaler.transform(df_single), 0.0, 1.0)
    with torch.inference_mode():
        logits = model(torch.tensor(scaled_clipped, dtype=torch.float32))
        prob_neutral = torch.sigmoid(logits).item()
    result_neutral = {"ddos_probability": prob_neutral, "label": "DDoS" if prob_neutral >= 0.5 else "BENIGN"}

    # ==========================================================
    # Verification Decision Logic:
    # ==========================================================
    if total_pkts < MIN_PACKETS_THRESHOLD:
        status = "BENIGN (Short Connection Filter)"
        mitigation_action = "FORWARD (Allow) - Packets < 15, insufficient for DDoS"
        confidence = "Normal (Short Flow)"
    elif prob_neutral < PROB_SUSPICIOUS_THRESHOLD:
        status = "BENIGN"
        mitigation_action = "FORWARD (Allow)"
        confidence = f"Safe ({prob_neutral:.2%})"
    elif prob_neutral < PROB_ATTACK_THRESHOLD:
        status = "SUSPICIOUS TRAFFIC"
        mitigation_action = "RATE_LIMIT / TIME-WINDOW MONITOR (Do not drop yet!)"
        confidence = f"Suspicious ({prob_neutral:.2%})"
    else:
        status = "CONFIRMED ATTACK (DDoS)"
        mitigation_action = "BLOCK (Install OpenFlow Drop Rule)"
        confidence = f"High Confidence Attack ({prob_neutral:.2%})"

    print(f"\n[Flow #{i + 1}] {row.get('src_ip', '-')}:{row.get('src_port', '-')} -> {row.get('dst_ip', '-')}:{row.get('dst_port', '-')}")
    print(f"  • Total Packets       : {total_pkts} (Fwd: {fwd_pkts}, Bwd: {bwd_pkts})")
    print(f"  • Raw Prediction      : {result_raw['label']} (Prob: {prob_raw:.4%})")
    print(f"  • Inbound=0 Neutral   : {result_neutral['label']} (Prob: {prob_neutral:.4%})")
    print(f"  ★ Verification Result : {status}")
    print(f"  🛡️ Mitigation Action  : {mitigation_action}")
