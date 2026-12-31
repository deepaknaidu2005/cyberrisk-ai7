CICIDS2017 Dataset Directory
============================

Place one or more official CICIDS2017 CSV files (GeneratedLabelledFlows /
MachineLearningCVE format) into this directory to train Random Forest,
XGBoost, and Isolation Forest on real benchmark network-flow data.

Recommended files from CICIDS2017 (Canadian Institute for Cybersecurity):
  - Monday-WorkingHours.pcap_ISCX.csv
  - Tuesday-WorkingHours.pcap_ISCX.csv
  - Wednesday-workingHours.pcap_ISCX.csv
  - Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
  - Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
  - Friday-WorkingHours-Morning.pcap_ISCX.csv
  - Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
  - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

After placing the CSV files here, run:
  python -m backend.ml.train_pipeline

The pipeline automatically:
  - Strips whitespace from column names
  - Maps aliases to the canonical schema
  - Removes inf/NaN/duplicate rows
  - Splits train/test with zero data leakage (stratified)
  - Fits preprocessing strictly on training data
  - Trains Random Forest, XGBoost, and Isolation Forest (on BENIGN flows)
  - Saves evaluation metrics and feature schema metadata
