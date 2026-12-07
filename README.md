# Automatic DDoS Detection & Mitigation System on SDN using Deep Neural Network

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.0%2B-EE4C2C.svg?logo=pytorch&logoColor=white)](https://pytorch.org/)
[![SDN](https://img.shields.io/badge/SDN-OpenFlow%201.3-orange.svg)](https://opennetworking.org/openflow/)
[![Controller](https://img.shields.io/badge/Ryu-SDN%20Controller-green.svg)](https://ryu-sdn.org/)


---

## ภาพรวมโครงการ (Project Overview)

โครงการนี้พัฒนาระบบตรวจจับและระงับการโจมตี Distributed Denial of Service (DDoS) แบบอัตโนมัติบนเครือข่าย **Software-Defined Networking (SDN)** โดยใช้ **Deep Neural Network (DNN)** เชื่อมต่อวงจรปิด (Closed-Loop System) เข้ากับ **Ryu SDN Controller** และ **OpenFlow Switch**

ระบบสามารถสกัดคุณลักษณะของ Network Flows ได้แบบ Real-time, ตรวจจับทราฟฟิกผิดปกติด้วยโมเดล DNN ที่มีความแม่นยำสูง, มีกลไกการกรองเพื่อลดอัตราการแจ้งเตือนผิดพลาด (**False Positive Mitigation**), และสั่งการออกกฎ **Flow Rule (Action: Drop)** เพื่อสกัดกั้นการโจมตีที่ระดับ Data Plane ได้ทันที พร้อมระบบคืนสิทธิ์อัตโนมัติ (**Auto-Unblock**) ผ่าน Hard Timeout

```text
[Mininet Testbed: Normal Hosts + DDoS Attackers (Scapy / hping3)]
                               │
                               ▼
     [OpenFlow 1.3 Switch (Data Plane / Open vSwitch)]
          │                                  ▲
          │ OFPFlowStatsRequest / Reply      │ OFPFlowMod (Drop Match Source)
          ▼ (Periodic Polling)               │ (hard_timeout = 60-300s)
┌────────────────────────────────────────────┴─────────────────────────────┐
│                          Ryu SDN Controller                              │
│                                                                          │
│  [Flow Feature Extraction]  ──►  [MinMaxScaler (scaler.pkl)]             │
│                                              │                           │
│                                              ▼                           │
│                              [DNN Model Inference (PyTorch)]             │
│                                              │                           │
│                                              ▼                           │
│                         [Verification Layer & Suspicion Score]           │
│                                 │                    │                   │
│                    Score >= THRESHOLD        Score < THRESHOLD           │
│                             │                        │                   │
│                      [Issue FlowMod Drop]       [Allow Traffic]          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## คุณสมบัติเด่นของระบบ (Key Features)

1. **End-to-End Closed-Loop Automation**:
   * ตรวจจับและบล็อกการโจมตีแบบอัตโนมัติ ไม่หยุดอยู่แค่การทดสอบโมเดลแบบ Offline แต่เชื่อมต่อการบังคับใช้นโยบายเครือข่าย (Mitigation) ที่ระดับ Switch ทันที
2. **High-Precision DDoS Detection (DNN)**:
   * โครงสร้าง Feedforward DNN พร้อม Batch Normalization และ Dropout ป้องกัน Overfitting
   * ทดสอบประเมินผลแบบข้ามวัน (**Cross-Day Evaluation**): เทรนด้วยชุดข้อมูลวันที่ 1 (`01-12`) และทดสอบความแม่นยำกับวันที่ 2 (`03-11`)
3. **False Positive Management (Verification Layer)**:
   * **TCP Short Connection Filtering**: กรอง Flow สั้นเพื่อป้องกันการตัดสินใจผิดพลาด
   * **Suspicion Score / Confirmation Window**: ยืนยันพฤติกรรมข้ามช่วงเวลาก่อนตัดสินใจบล็อก ลดค่า False Positive Rate ลงเหลือเพียง **~0.30%**
4. **Auto-Unblock Recovery**:
   * กำหนด `hard_timeout` บน OpenFlow Flow Table เพื่อปลดบล็อกอัตโนมัติ ป้องกันปัญหา Host ปกติถูกตัดสัญญาณถาวร
5. **Ultra-Low Latency Inference**:
   * ความเร็วในการทำนายระดับ Sub-millisecond (~0.0038 ms/flow) รองรับปริมาณทราฟฟิกได้มากกว่า 260,000 flows/วินาที

---

## ชุดข้อมูลที่ใช้ในโครงการ (Dataset Information)

โครงการนี้ใช้ชุดข้อมูลมาตรฐาน **CICDDoS2019** ในการฝึกสอนและประเมินผลระบบ:
* **แหล่งอ้างอิงและดาวน์โหลดชุดข้อมูลต้นฉบับ:** [UNB CICDDoS2019 Dataset](https://www.unb.ca/cic/datasets/ddos-2019.html) (Canadian Institute for Cybersecurity)

### รายละเอียดชุดข้อมูลและการจัดการใน Repository
* **ข้อจำกัดด้านขนาดไฟล์ของ Raw Dataset:** เนื่องจากชุดข้อมูลดิบต้นฉบับ (`CSV-01-12` และ `CSV-03-11`) มีขนาดใหญ่มาก (หลายสิบ Gigabytes และมีปริมาณทราฟฟิกรวมหลายสิบล้าน Records) จึงไม่สามารถอัปโหลดไฟล์ดิบทั้งหมดขึ้นบน GitHub Repository ได้โดยตรง
* **ชุดข้อมูลพร้อมใช้งาน (Preprocessed Dataset):** ภายในโฟลเดอร์ `data/processed/` ได้จัดเตรียมไฟล์ข้อมูลที่ผ่านกระบวนการ Data Pipeline (ทำความสะอาด, กำจัด Metadata ป้องกัน Data Leakage, ปรับสเกล และสุ่มตัวอย่างครบทุกประเภทการโจมตี) พร้อมสำหรับการฝึกสอนและทดสอบโมเดลได้ทันที:
  * `cleaned_ddos_01_12.csv`: ข้อมูล Day 1 สำหรับใช้เป็น **Training Set** (~179 MB)
  * `cleaned_ddos_03_11.csv`: ข้อมูล Day 2 สำหรับใช้เป็น **Testing Set** (~140 MB)
* **การประมวลผลจาก Raw Dataset ด้วยตนเอง (Optional):** หากดาวน์โหลดไฟล์ดิบมาจากเว็บไซต์ทางการ สามารถนำมาวางไว้ในโฟลเดอร์ `data/raw/` แล้วรัน Pipeline เพื่อสร้างชุดข้อมูลใหม่ได้:
  ```bash
  python ml_pipeline/data_prep.py --input_dir data/raw/CSV-01-12/01-12 --output_dir data/processed/
  ```

---

## ประสิทธิภาพและการประเมินผล (Evaluation & Benchmark Results)

ผลการทดสอบโมเดลบนชุดข้อมูลทดสอบอิสระ **CICDDoS2019 Day 2 (`CSV-03-11`)** จำนวน **174,104 ตัวอย่าง** (BENIGN: 34,104 / DDoS: 140,000):

| ตัวชี้วัด (Metric) | ผลลัพธ์ (Performance) |
| :--- | :---: |
| **Accuracy (ความแม่นยำรวม)** | **99.80%** |
| **Precision (ความแม่นยำของการระบุ DDoS)** | **99.86%** |
| **Recall / Detection Rate (ความครอบคลุม)** | **99.89%** |
| **F1-Score** | **99.88%** |
| **ROC-AUC Score** | **99.98%** |
| **False Positive Rate (FPR)** | **0.55%** (ลดเหลือ **0.30%** ด้วย Adaptive Threshold) |
| **Inference Latency** | **~0.0038 ms** ต่อ 1 Flow |
| **Throughput** | **~261,924 flows/sec** |

### ความแม่นยำจำแนกตามประเภทการโจมตี (Per-Class Accuracy):
* **BENIGN (ทราฟฟิกปกติ)**: 99.44%
* **NetBIOS**: 100.00%
* **UDP Flood**: 100.00%
* **MSSQL**: 99.99%
* **LDAP**: 99.86%
* **SYN Flood**: 99.86%
* **Portmap**: 99.45%

---

## โครงสร้างไดเรกทอรี (Repository Structure)

```text
├── data/
│   ├── raw/                          # Raw CSV dataset จาก CICDDoS2019 (อยู่ใน .gitignore)
│   └── processed/                    # ชุดข้อมูลที่คลีนแล้วและ Preprocessing Artifacts
│       ├── cleaned_ddos_01_12.csv    # Cleaned Day 1 Dataset (Training Set)
│       ├── cleaned_ddos_03_11.csv    # Cleaned Day 2 Dataset (Testing Set)
│       ├── feature_columns.json      # ลำดับฟีเจอร์ 67 ค่าที่โมเดลคาดหวัง
│       ├── label_mapping.json        # ดิกชันนารีแปลง Label ตัวอักษร -> รหัสตัวเลข
│       └── scaler.pkl                # MinMaxScaler ที่ Fit จาก Training Set
│
├── models/
│   ├── dnn_ddos_model.pt             # PyTorch Deployment Package สำหรับ Ryu Controller
│   └── best_dnn_weights.pt           # Model Checkpoint Weights ที่ดีที่สุด
│
├── evaluations/
│   ├── evaluation_report.json        # ผลสรุปตัวชี้วัดการประเมินโมเดล (Day 2)
│   ├── evaluation_summary.png        # กราฟ Loss, F1, Confusion Matrix, ROC
│   └── raw_csv_metrics.json          # ผลประเมินบน Raw CSV แบบ Balanced Sample
│
├── ml_pipeline/
│   ├── data_prep.py                  # Pipeline สกัดและทำความสะอาดข้อมูลดิบ
│   ├── train_dnn.py                  # สคริปต์สร้างและเทรนโมเดล DNN ด้วย PyTorch
│   ├── predict_ddos.py               # Core Module ทำนายผล Real-time
│   ├── load_model.py                 # ยูทิลิตี้สำหรับโหลดและทดสอบโมเดล
│   ├── test_real_ddos.py             # สคริปต์ทดสอบและวัดผลกับ Raw Dataset ขนาดใหญ่
│   ├── check_udplag.py               # สคริปต์ตรวจสอบความสมบูรณ์ของข้อมูล UDPLag
│   └── eda.ipynb                     # Jupyter Notebook วิเคราะห์ข้อมูล (EDA)
│
├── sdn_controller/
│   ├── flow_mitigation_controller.py # Ryu SDN Controller พร้อมกลไกตรวจจับและตัดทราฟฟิก
│   ├── flow_stats_controller_v2.py   # Ryu Controller บันทึกสถิติ Flow Rate
│   ├── packet_feature_extractor_v3.py# สคริปต์สกัด 67 ฟีเจอร์จากไฟล์ .pcap (Scapy)
│   ├── test_live_dnn.py              # ทดสอบโมเดลจำลองร่วมกับสถิติ SDN Testbed
│   ├── evaluate_false_positives.py   # ทดสอบประเมิน Verification Layer บน Testbed
│   ├── requirements-wsl.txt          # รายการไลบรารีสำหรับรันบน Ubuntu / WSL
│   └── sample_data/
│       ├── flow_features_v3.csv      # ข้อมูล Flow ตัวอย่างจาก SDN Testbed
│       └── tcp_short_features.csv    # ข้อมูล TCP Short Connections ตัวอย่าง
│
├── requirements.txt                  # รายการไลบรารี Python หลัก
├── pyrightconfig.json                # การตั้งค่า Type Checking
├── .gitignore                        # รายการยกเว้นไฟล์ขนาดใหญ่และไฟล์ชั่วคราว
└── README.md                         # เอกสารแนะนำโครงการ
```

---

## เริ่มต้นใช้งาน (Quick Start Guide)

### 1. ติดตั้งไลบรารีที่จำเป็น

```bash
# Clone โปรเจค
git clone https://github.com/Soufe/dsi490-ddos-project.git
cd dsi490-ddos-project

# ติดตั้ง Dependencies
pip install -r requirements.txt
```

### 2. ทดสอบการทำนายผล (Inference)

สามารถทดสอบรันการทำนายผลทราฟฟิกผ่าน [ml_pipeline/predict_ddos.py](ml_pipeline/predict_ddos.py) หรือ [ml_pipeline/load_model.py](ml_pipeline/load_model.py):

```bash
# รันโหลดโมเดลและทดสอบ Inference
python ml_pipeline/load_model.py --mode full

# ทดสอบรันการประเมินผลเต็มรูปแบบบนชุดข้อมูล Day 2
python ml_pipeline/test_real_ddos.py --dataset data/raw/CSV-03-11/03-11 --samples 5000
```

### 3. รัน Ryu SDN Controller (Mitigation Mode)

บนสภาพแวดล้อมที่ติดตั้ง **Ryu** และ **Mininet** (แนะนำ Ubuntu / WSL2):

```bash
cd sdn_controller

# ติดตั้ง Dependencies สำหรับ Controller
pip install -r requirements-wsl.txt

# สั่งรัน Ryu Controller พร้อมระบบ Mitigation อัตโนมัติ
ryu-manager flow_mitigation_controller.py
```

ในอีก Terminal รัน Mininet เพื่อจำลอง Topology:

```bash
sudo mn --topo single,3 --mac --controller remote --switch ovsk
```

---

## ใบอนุญาต (License)

โครงการนี้จัดทำขึ้นเพื่อการศึกษาและการวิจัยภายใต้สัญญาอนุญาตแบบ [MIT License](LICENSE)
