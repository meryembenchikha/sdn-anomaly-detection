# AI-Based Network Anomaly Detection in SDN

## Project Overview

This academic project implements an AI-based network anomaly detection and mitigation system in a Software-Defined Networking (SDN) environment.

The solution combines Mininet, Open vSwitch, Ryu, and a Random Forest classifier to detect suspicious network traffic and dynamically block confirmed attacks using OpenFlow rules.

## Objectives

- Build an SDN network using Mininet and Ryu.
- Generate legitimate and controlled attack traffic.
- Construct and analyze a network traffic dataset.
- Train and compare Machine Learning classifiers.
- Evaluate generalization using Leave-One-Campaign-Out (LOCO) validation.
- Deploy a Random Forest model through an HTTP prediction service.
- Integrate ML predictions into the Ryu controller.
- Mitigate suspicious traffic using OpenFlow rules.
- Visualize results through a Streamlit dashboard.

## Architecture

| Component | Role |
|---|---|
| Mininet | Network emulation |
| Open vSwitch | SDN switch |
| Ryu | SDN controller |
| Random Forest | Traffic classification |
| ML Service | Model prediction API |
| Streamlit | Monitoring dashboard |

### Network topology

| Host | IP address | Role |
|---|---|---|
| h1 | 10.0.0.50 | Controlled attack source |
| h2 | 10.0.0.1 | Legitimate traffic source |
| h3 | 10.0.0.100 | Destination server |
| s1 | - | Open vSwitch |

## Dataset

- 5,243 traffic samples
- 18 PCAP files
- 3 experimental campaigns
- 4 traffic classes

| Class | Samples |
|---|---:|
| Benign | 3,413 |
| Controlled SYN test | 900 |
| Controlled ICMP test | 600 |
| Controlled UDP test | 330 |
| **Total** | **5,243** |

### Features

`protocol`, `packet_length`, `src_port`, `dst_port`, `tcp_flags`, `icmp_type`, `icmp_code`, `inter_arrival_ms`.

## Machine Learning

Evaluated classifiers:

- Random Forest
- Decision Tree
- K-Nearest Neighbors
- Support Vector Machine
- XGBoost

Random Forest was selected for deployment.

Evaluation metrics include Accuracy, Precision, Recall, Macro F1-score, Balanced Accuracy, confusion matrices, and training and prediction times.

A Leave-One-Campaign-Out validation protocol was used.

**Note:** The reported perfect scores concern the controlled experimental dataset. They do not guarantee equivalent performance on real-world networks.

## Detection and Mitigation

The ML prediction service loads the trained Random Forest model. The Ryu controller sends relevant traffic features to the service. Suspicious traffic can trigger temporary OpenFlow drop rules after the configured confirmation mechanism.

## Repository Structure

- `dataset/`: enriched network traffic dataset
- `models/`: trained Random Forest models
- `mininet/`: network topology
- `ryu/`: SDN monitoring controller
- `service_ml/`: prediction API
- `dashboard/`: Streamlit dashboard
- `validation/`: metrics, models, reports and confusion matrices
- `rapport/`: experimental analysis, graphs, tables and evidence

## Technologies

Python, Scikit-learn, Pandas, Joblib, Streamlit, Plotly, Mininet, Open vSwitch, Ryu, OpenFlow 1.3 and Ubuntu Linux.

## Running the Project

The ML service and Ryu controller require their respective Python environments.

### ML service

```bash
cd ~/sdn-anomaly-detection/service_ml
python service_ml.py
```

### Ryu controller

```bash
ryu-manager ~/sdn-anomaly-detection/ryu/sdn_ml_monitor.py
```

### Mininet

```bash
sudo mn --custom ~/sdn-anomaly-detection/mininet/topologie_sdn.py \
  --topo sdn3 \
  --controller=remote,ip=127.0.0.1,port=6653 \
  --switch ovs,protocols=OpenFlow13
```

### Dashboard

```bash
streamlit run ~/sdn-anomaly-detection/dashboard/app.py
```

The execution paths and dashboard data paths may require adjustment outside the original development environment.

## Experimental Results

See `validation/` and `rapport/` for model comparison, LOCO metrics, confusion matrices, performance charts, Ryu logs and OpenFlow blocking evidence.

## Limitations

- Experiments were performed in a controlled Mininet environment.
- Only a limited number of traffic classes and attack scenarios were evaluated.
- External dataset validation and physical SDN testing remain future work.
- Real-time inference latency requires further evaluation.

## Future Work

- Add more attack scenarios and traffic data.
- Evaluate on external network datasets.
- Optimize inference latency.
- Explore explainable AI.
- Test on physical SDN infrastructure.

## Academic Project

**Topic:** AI-Based Network Anomaly Detection in Software-Defined Networking (SDN).
