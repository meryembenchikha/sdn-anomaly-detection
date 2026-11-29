from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import math
import joblib
import pandas as pd

BASE = Path.home() / "sdn_final_project_v3" / "deploiement"
MODEL_PATH = BASE / "random_forest_final.joblib"

HOST = "127.0.0.1"
PORT = 8765

FEATURES = [
    "protocol",
    "packet_length",
    "src_port",
    "dst_port",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "inter_arrival_ms"
]

if not MODEL_PATH.exists():
    raise FileNotFoundError(f"Modèle introuvable : {MODEL_PATH}")

model = joblib.load(MODEL_PATH)

if list(model.feature_names_in_) != FEATURES:
    raise RuntimeError("Ordre des variables incompatible avec le modèle.")

if type(model).__name__ != "RandomForestClassifier":
    raise RuntimeError("Le modèle chargé n'est pas un Random Forest.")

print("Modèle chargé :", MODEL_PATH)
print("Type :", type(model).__name__)
print("Classes :", list(model.classes_))


class MLHandler(BaseHTTPRequestHandler):

    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {
                "status": "ok",
                "model": type(model).__name__,
                "classes": list(model.classes_),
                "features": FEATURES
            })
        else:
            self.send_json(404, {"error": "Endpoint inconnu"})

    def do_POST(self):
        if self.path != "/predict":
            self.send_json(404, {"error": "Endpoint inconnu"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length <= 0 or length > 10000:
                raise ValueError("Taille de requête invalide.")

            payload = json.loads(
                self.rfile.read(length).decode("utf-8")
            )

            if not isinstance(payload, dict):
                raise ValueError("Un objet JSON est attendu.")

            missing = [f for f in FEATURES if f not in payload]
            if missing:
                raise ValueError(f"Variables manquantes : {missing}")

            values = []
            for feature in FEATURES:
                value = float(payload[feature])
                if not math.isfinite(value):
                    raise ValueError(f"Valeur invalide : {feature}")
                values.append(value)

            data = pd.DataFrame([values], columns=FEATURES)
            prediction = str(model.predict(data)[0])

            self.send_json(200, {
                "prediction": prediction,
                "is_benign": prediction == "benign"
            })

        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception as exc:
            self.send_json(500, {"error": str(exc)})

    def log_message(self, format, *args):
        print("[HTTP]", format % args)


server = ThreadingHTTPServer((HOST, PORT), MLHandler)

print(f"Service ML actif sur http://{HOST}:{PORT}")
print("Modèle : Random Forest")
print("Endpoint santé : GET /health")
print("Endpoint prédiction : POST /predict")

try:
    server.serve_forever()
except KeyboardInterrupt:
    print("\nArrêt du service ML.")
finally:
    server.server_close()
