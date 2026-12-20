# AI-Based Intrusion Detection System (IDS)

## Project overview
This mini project demonstrates a defensive, machine-learning-based IDS. It classifies a small set of network-traffic statistics as **Normal** or **Attack** using a Random Forest classifier.

## Requirements
- Python 3.9 or later
- pandas
- scikit-learn
- joblib

## Run on Windows
1. Extract the ZIP file.
2. Open Command Prompt in the extracted `AI_IDS_Mini_Project` folder.
3. (Recommended) Create a virtual environment:
   `py -m venv .venv`
4. Activate it:
   `.venv\Scripts\activate`
5. Install packages:
   `py -m pip install -r requirements.txt`
6. Train the model:
   `py train.py`
7. Start the interactive IDS:
   `py main.py`
8. Choose option `2` to run the two ready-made demonstration cases, or option `1` to enter your own traffic statistics.

If `py` is not recognized, try `python` instead.

## Input features
- packet_count: number of packets in the observed flow/window
- failed_connections: failed connection attempts
- avg_packet_size: average packet size in bytes
- duration_seconds: observed connection duration
- unique_ports: number of distinct destination ports
- bytes_sent: total bytes sent in the observation

## Important academic limitation
The included CSV is **synthetic demonstration data**. The model demonstrates an end-to-end ML workflow; it is not trained on live network captures and must not be presented as a production-grade IDS. Real deployments require representative, labelled data, traffic capture, careful validation, privacy controls, and human review. A high score on synthetic data does not prove real-world detection performance.

## Project files
- `generate_data.py`: creates synthetic dataset
- `network_traffic.csv`: generated training dataset (created on first run if absent)
- `train.py`: trains and evaluates the classifier
- `ids_model.joblib`: saved model created by training
- `main.py`: interactive prediction interface
- `requirements.txt`: Python dependencies
