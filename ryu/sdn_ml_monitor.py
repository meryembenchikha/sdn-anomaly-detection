from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.lib import hub

from collections import defaultdict
import json
import time
import urllib.request
import urllib.error


ML_URL = "http://127.0.0.1:8765/predict"

ATTACKER_IP = "10.0.0.50"
SERVER_IP = "10.0.0.100"
TARGET_PORT = 5201

BLOCKING_ENABLED = True
DETECTION_THRESHOLD = 5
DETECTION_WINDOW = 3
BLOCK_DURATION = 30

class SDNMLMonitor(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SDNMLMonitor, self).__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.previous_packet_time = None
        self.prediction_count = 0

        self.detection_times = defaultdict(list)
        self.blocked_flows = set()
        self.detection_lock = hub.Semaphore()

        self.logger.info("SDN-ML initialisé")
        self.logger.info("Blocage automatique : %s", BLOCKING_ENABLED)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        delete = parser.OFPFlowMod(
            datapath=datapath,
            table_id=ofproto.OFPTT_ALL,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY
        )
        datapath.send_msg(delete)

        flow = parser.OFPFlowMod(
            datapath=datapath,
            priority=0,
            match=parser.OFPMatch(),
            instructions=[
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS,
                    [parser.OFPActionOutput(
                        ofproto.OFPP_CONTROLLER,
                        ofproto.OFPCML_NO_BUFFER
                    )]
                )
            ]
        )
        datapath.send_msg(flow)

        self.logger.info(
            "Switch connecté : DPID=%s - surveillance active",
            datapath.id
        )

    def extract_features(self, msg, pkt):
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return None

        protocol = int(ip_pkt.proto)
        features = {
            "protocol": protocol,
            "packet_length": int(msg.total_len),
            "src_port": 0,
            "dst_port": 0,
            "tcp_flags": 0,
            "icmp_type": 0,
            "icmp_code": 0,
            "inter_arrival_ms": 0.0
        }

        if protocol == 6:
            p = pkt.get_protocol(tcp.tcp)
            if p:
                features["src_port"] = int(p.src_port)
                features["dst_port"] = int(p.dst_port)
                features["tcp_flags"] = int(p.bits)

        elif protocol == 17:
            p = pkt.get_protocol(udp.udp)
            if p:
                features["src_port"] = int(p.src_port)
                features["dst_port"] = int(p.dst_port)

        elif protocol == 1:
            p = pkt.get_protocol(icmp.icmp)
            if p:
                features["icmp_type"] = int(p.type)
                features["icmp_code"] = int(p.code)

        now = time.time()
        if self.previous_packet_time is not None:
            features["inter_arrival_ms"] = max(
                0.0, (now - self.previous_packet_time) * 1000.0
            )
        self.previous_packet_time = now

        return features

    def install_block(self, datapath, src_ip, dst_ip, protocol):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_fields = {
            "eth_type": 0x0800,
            "ipv4_src": src_ip,
            "ipv4_dst": dst_ip,
            "ip_proto": protocol
        }

        if protocol == 6:
            match_fields["tcp_dst"] = TARGET_PORT
        elif protocol == 17:
            match_fields["udp_dst"] = TARGET_PORT
        else:
            return

        match = parser.OFPMatch(**match_fields)

        # Aucune action = suppression du paquet.
        flow = parser.OFPFlowMod(
            datapath=datapath,
            command=ofproto.OFPFC_ADD,
            priority=100,
            match=match,
            instructions=[],
            idle_timeout=15,
            hard_timeout=BLOCK_DURATION,
            flags=ofproto.OFPFF_SEND_FLOW_REM
        )

        datapath.send_msg(flow)

        self.logger.warning(
            "[BLOCAGE ACTIF] %s -> %s | protocole=%s | port=%s | durée=%ss",
            src_ip, dst_ip, protocol, TARGET_PORT, BLOCK_DURATION
        )


    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        msg = ev.msg
        match = msg.match

        src_ip = match.get("ipv4_src")
        dst_ip = match.get("ipv4_dst")
        protocol = match.get("ip_proto")

        if src_ip is None or dst_ip is None or protocol is None:
            return

        key = (msg.datapath.id, src_ip, dst_ip, int(protocol))

        with self.detection_lock:
            was_blocked = key in self.blocked_flows
            self.blocked_flows.discard(key)
            self.detection_times.pop(key, None)

        if was_blocked:
            self.logger.info(
                "[BLOCAGE EXPIRE] %s -> %s | protocole=%s | clé libérée",
                src_ip, dst_ip, protocol
            )

    def evaluate_detection(self, datapath, src_ip, dst_ip, protocol, prediction):
        if not BLOCKING_ENABLED:
            return

        # Limitation stricte au scénario de laboratoire.
        if src_ip != ATTACKER_IP or dst_ip != SERVER_IP:
            return

        expected = {
            6: "controlled_syn_test",
            17: "controlled_udp_test"
        }

        if prediction != expected.get(protocol):
            return

        key = (datapath.id, src_ip, dst_ip, protocol)
        now = time.time()

        with self.detection_lock:
            times = [
                t for t in self.detection_times[key]
                if now - t <= DETECTION_WINDOW
            ]
            times.append(now)
            self.detection_times[key] = times

            if len(times) < DETECTION_THRESHOLD:
                self.logger.info(
                    "[CONFIRMATION] %s : %s/%s détections",
                    prediction, len(times), DETECTION_THRESHOLD
                )
                return

            if key in self.blocked_flows:
                return

            self.blocked_flows.add(key)

        self.install_block(datapath, src_ip, dst_ip, protocol)

    def query_ml_service(self, features, src_ip, dst_ip, datapath):
        try:
            payload = json.dumps(features).encode("utf-8")
            request = urllib.request.Request(
                ML_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST"
            )

            with urllib.request.urlopen(request, timeout=2) as response:
                result = json.loads(response.read())

            prediction = result["prediction"]
            self.prediction_count += 1

            self.logger.info(
                "[PREDICTION %s] %s -> %s | Classe=%s | Variables=%s",
                self.prediction_count, src_ip, dst_ip,
                prediction, features
            )

            if prediction != "benign":
                self.logger.warning(
                    "[DETECTION] %s -> %s | %s",
                    src_ip, dst_ip, prediction
                )

            self.evaluate_detection(
                datapath, src_ip, dst_ip,
                features["protocol"], prediction
            )

        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
            self.logger.error("Erreur service ML : %s", exc)
        except Exception as exc:
            self.logger.exception("Erreur prédiction : %s", exc)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return

        src = eth_pkt.src
        dst = eth_pkt.dst

        self.mac_to_port.setdefault(datapath.id, {})
        self.mac_to_port[datapath.id][src] = in_port

        features = self.extract_features(msg, pkt)

        # Analyse uniquement le trafic destiné au serveur sur le port 5201.
        if features is not None:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)

            relevant = (
                ip_pkt is not None
                and ip_pkt.dst == SERVER_IP
                and features["protocol"] in (6, 17)
                and features["dst_port"] == TARGET_PORT
            )

            if relevant:
                hub.spawn(
                    self.query_ml_service,
                    features,
                    ip_pkt.src,
                    ip_pkt.dst,
                    datapath
                )

        out_port = self.mac_to_port[datapath.id].get(
            dst, ofproto.OFPP_FLOOD
        )

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=[parser.OFPActionOutput(out_port)],
            data=msg.data
        )
        datapath.send_msg(out)
