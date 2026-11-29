from pathlib import Path
import json
import subprocess
import urllib.request

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

# =========================================================
# CONFIGURATION
# =========================================================
HOME = Path.home()
BASE = HOME / "sdn_final_project_v3"
ARCHIVE = BASE / "resultats_experimentaux_20261129"
REPORT = ARCHIVE / "rapport"
TABLES = REPORT / "tableaux"
PROOFS = REPORT / "preuves"
DEPLOY = BASE / "deploiement"
RYU_LOG = HOME / "ryu" / "sdn_ml_monitor.log"

st.set_page_config(
    page_title="SDN | Intelligent Security Platform",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =========================================================
# DESIGN PROFESSIONNEL
# =========================================================
st.markdown("""
<style>
.stApp {
    background: #0b1220;
    color: #e2e8f0;
}
[data-testid="stSidebar"] {
    background: #101b2d;
    border-right: 1px solid #26364d;
}
.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
    max-width: 1500px;
}
h1, h2, h3 {
    color: #f1f5f9 !important;
    font-weight: 650 !important;
}
p, label, .stMarkdown {
    color: #cbd5e1;
}
[data-testid="stMetric"] {
    background: #142238;
    border: 1px solid #2b405c;
    border-radius: 10px;
    padding: 16px;
}
[data-testid="stMetricLabel"] {
    color: #9fb2c9 !important;
}
[data-testid="stMetricValue"] {
    color: #38bdf8 !important;
}
div[data-testid="stDataFrame"] {
    border: 1px solid #293d58;
    border-radius: 8px;
}
hr {
    border-color: #293d58;
}
.stTabs [data-baseweb="tab"] {
    color: #cbd5e1;
}
.stTabs [aria-selected="true"] {
    color: #38bdf8 !important;
}
section[data-testid="stSidebar"] .stRadio label {
    font-size: 15px;
}
.small-note {
    color: #94a3b8;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)

# =========================================================
# FONCTIONS
# =========================================================
@st.cache_data(ttl=10)
def load_dataset():
    path = BASE / "sdn_dataset_enriched_v3.csv"
    return pd.read_csv(path) if path.exists() else pd.DataFrame()

def read_json(path):
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}

def read_text(path, limit=15000):
    try:
        return path.read_text(errors="replace")[-limit:]
    except Exception:
        return ""

def show_table(path, title=None):
    if title:
        st.markdown(f"#### {title}")
    if path.exists():
        data = pd.read_csv(path)
        st.dataframe(data, use_container_width=True, hide_index=True)
        return data
    st.info(f"Fichier indisponible : {path.name}")
    return None

def get_health():
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/health"
        )
        with urllib.request.urlopen(req, timeout=2) as response:
            return json.loads(response.read().decode()), True
    except Exception as error:
        return {"error": str(error)}, False

def get_ovs_flows():
    try:
        result = subprocess.run(
            ["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13",
             "dump-flows", "s1"],
            capture_output=True, text=True, timeout=3
        )
        return result.stdout, result.returncode == 0
    except Exception as error:
        return str(error), False

def get_docker_containers():
    try:
        result = subprocess.run(
            ["docker", "ps", "--format",
             "{{.Names}} | {{.Image}} | {{.Status}}"],
            capture_output=True, text=True, timeout=4
        )
        if result.returncode == 0:
            return result.stdout.strip(), True
        return result.stderr.strip(), False
    except Exception as error:
        return str(error), False

def event_count(log, tag):
    return sum(tag in line for line in log.splitlines())

def architecture_diagram(nodes, edges, height=430):
    fig = go.Figure()

    for source, target in edges:
        x0, y0, _ = nodes[source]
        x1, y1, _ = nodes[target]
        fig.add_trace(go.Scatter(
            x=[x0, x1], y=[y0, y1],
            mode="lines",
            line=dict(color="#64748b", width=2.5),
            hoverinfo="skip",
            showlegend=False
        ))

    for key, (x, y, label) in nodes.items():
        fig.add_trace(go.Scatter(
            x=[x], y=[y],
            mode="markers+text",
            marker=dict(
                size=42,
                color="#0e7490" if key in ("ryu", "ml", "docker")
                else "#2563eb",
                line=dict(color="#bae6fd", width=1.5)
            ),
            text=[label],
            textposition="bottom center",
            textfont=dict(color="#e2e8f0", size=12),
            hoverinfo="text",
            showlegend=False
        ))

    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="#0b1220",
        plot_bgcolor="#0b1220",
        xaxis=dict(visible=False),
        yaxis=dict(visible=False),
        margin=dict(l=20, r=20, t=20, b=55)
    )
    return fig

# =========================================================
# CHARGEMENT
# =========================================================
df = load_dataset()
health, service_ok = get_health()
ryu_log = read_text(RYU_LOG, 30000)
flows, ovs_ok = get_ovs_flows()
docker_output, docker_ok = get_docker_containers()

predictions = event_count(ryu_log, "[PREDICTION")
detections = event_count(ryu_log, "[DETECTION]")
blocks = event_count(ryu_log, "[BLOCAGE ACTIF]")
drop_rules = sum(
    "actions=drop" in line and "priority=100" in line
    for line in flows.splitlines()
)

# =========================================================
# NAVIGATION
# =========================================================
with st.sidebar:
    st.markdown("## SDN SECURITY PLATFORM")
    st.markdown(
        "<p class='small-note'>AI-based Network Anomaly Detection</p>",
        unsafe_allow_html=True
    )
    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Vue générale",
            "Dataset",
            "Évaluation des modèles",
            "Architectures",
            "Supervision réseau",
            "Preuves expérimentales"
        ]
    )

    st.divider()
    st.markdown("#### État des composants")
    st.write("Service ML : " + ("Connecté" if service_ok else "Indisponible"))
    st.write("Dataset : " + ("Chargé" if not df.empty else "Indisponible"))
    st.write("Open vSwitch : " + ("Accessible" if ovs_ok else "Non vérifié"))
    st.write("Docker : " + ("Accessible" if docker_ok else "Non vérifié"))

    if st.button("Actualiser les données", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.divider()
    st.caption("Projet académique — SDN et Machine Learning")

# =========================================================
# EN-TÊTE
# =========================================================
st.title("SDN Intelligent Security Platform")
st.markdown(
    "Détection des anomalies réseau par Machine Learning "
    "et mitigation automatique avec OpenFlow."
)
st.divider()

# =========================================================
# 1. VUE GENERALE
# =========================================================
if page == "Vue générale":
    st.header("Vue générale")

    if not df.empty:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Paquets du dataset", f"{len(df):,}")
        c2.metric("Campagnes expérimentales", df["campaign"].nunique())
        c3.metric("Classes de trafic", df["label"].nunique())
        c4.metric("Valeurs manquantes", int(df.isna().sum().sum()))

        st.markdown("### Analyse du trafic expérimental")
        left, right = st.columns(2)

        with left:
            counts = df["label"].value_counts().reset_index()
            counts.columns = ["Classe", "Nombre"]
            fig = px.pie(
                counts, names="Classe", values="Nombre",
                hole=0.55, title="Distribution des classes",
                color_discrete_sequence=px.colors.qualitative.Set2
            )
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)

        with right:
            campaigns = df["campaign"].value_counts().reset_index()
            campaigns.columns = ["Campagne", "Nombre"]
            fig = px.bar(
                campaigns, x="Campagne", y="Nombre",
                text_auto=True, title="Répartition par campagne"
            )
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.error("Dataset introuvable.")

    st.markdown("### État du système déployé")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Service Random Forest", "ACTIF" if service_ok else "INACTIF")
    c2.metric("Prédictions journalisées", predictions)
    c3.metric("Détections journalisées", detections)
    c4.metric("Événements de blocage", blocks)

    st.caption(
        "Les statistiques du dataset sont historiques. "
        "Les compteurs Ryu sont calculés à partir du journal disponible."
    )

# =========================================================
# 2. DATASET
# =========================================================
elif page == "Dataset":
    st.header("Exploration et qualité du dataset")

    if df.empty:
        st.error("Dataset introuvable.")
    else:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Observations", f"{len(df):,}")
        c2.metric("Variables", len(df.columns))
        c3.metric("Captures PCAP", df["capture"].nunique())
        c4.metric("Campagnes", df["campaign"].nunique())

        st.markdown("### Répartition des classes")
        counts = df["label"].value_counts().reset_index()
        counts.columns = ["Classe", "Nombre"]
        fig = px.bar(
            counts, x="Classe", y="Nombre", color="Classe",
            text_auto=True, title="Distribution des classes de trafic"
        )
        fig.update_layout(template="plotly_dark")
        st.plotly_chart(fig, use_container_width=True)

        st.markdown("### Répartition des protocoles")
        if "protocol" in df.columns:
            proto = df["protocol"].value_counts().reset_index()
            proto.columns = ["Protocole", "Nombre"]
            fig = px.bar(proto, x="Protocole", y="Nombre", text_auto=True)
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)

        st.markdown("### Contrôle de qualité")
        quality = pd.DataFrame({
            "Variable": df.columns,
            "Valeurs manquantes": df.isna().sum().values,
            "Valeurs uniques": df.nunique().values
        })
        st.dataframe(quality, use_container_width=True, hide_index=True)

        st.markdown("### Consultation des observations")
        selected = st.multiselect(
            "Classes à afficher",
            sorted(df["label"].dropna().unique()),
            default=sorted(df["label"].dropna().unique())
        )
        st.dataframe(
            df[df["label"].isin(selected)].head(300),
            use_container_width=True
        )

# =========================================================
# 3. EVALUATION DES MODELES
# =========================================================
elif page == "Évaluation des modèles":
    st.header("Évaluation et comparaison des modèles")

    st.markdown("### Modèle retenu pour le déploiement")
    if service_ok:
        st.success("Le service de prédiction est opérationnel.")
        st.json(health)
    else:
        st.warning("Le service ML ne répond pas actuellement.")

    st.divider()
    st.markdown("### Comparaison des algorithmes")
    st.caption(
        "Comparaison expérimentale des modèles évalués : "
        "Decision Tree, Random Forest, KNN, SVM et XGBoost."
    )
    show_table(TABLES / "comparaison_modeles.csv")

    st.markdown("### Validation croisée par campagne — LOCO")
    st.caption(
        "Leave-One-Campaign-Out : deux campagnes pour l'entraînement, "
        "une campagne indépendante pour le test, répétées sur trois folds."
    )
    show_table(TABLES / "moyennes_ecarts_types_loco.csv")
    show_table(
        ARCHIVE / "validation_loco" / "resultats_par_fold.csv",
        "Résultats détaillés par fold"
    )

    st.divider()
    st.markdown("### Métriques d'évaluation du Random Forest")
    show_table(
        TABLES / "random_forest_par_classe_et_fold.csv",
        "Précision, rappel et F1-score par classe et par fold"
    )
    show_table(
        TABLES / "detection_exacte_random_forest.csv",
        "Bilan de détection des classes d'attaque"
    )

    st.markdown("### Matrices de confusion")
    st.caption(
        "Les matrices ci-dessous correspondent aux validations par campagne. "
        "Chaque fold possède son propre ensemble de test."
    )

    tabs = st.tabs(["Fold 1", "Fold 2", "Fold 3"])
    for index, tab in enumerate(tabs, start=1):
        with tab:
            path = (
                ARCHIVE / "validation_loco" /
                f"confusion_fold{index}_random_forest.png"
            )
            if path.exists():
                st.image(str(path), use_container_width=True)
            else:
                st.info(f"Matrice du fold {index} indisponible.")

    global_matrix = BASE / "matrice_confusion_v3.png"
    if global_matrix.exists():
        st.markdown("### Matrice de confusion globale disponible")
        st.image(str(global_matrix), use_container_width=True)

    st.markdown("### Importance des caractéristiques")
    importance_path = BASE / "feature_importance_v3.csv"
    if importance_path.exists():
        imp = pd.read_csv(importance_path)
        st.dataframe(imp, use_container_width=True, hide_index=True)

        numeric = imp.select_dtypes(include="number")
        if not numeric.empty:
            value_col = numeric.columns[-1]
            name_col = next(
                (c for c in imp.columns if c not in numeric.columns),
                imp.columns[0]
            )
            fig = px.bar(
                imp.sort_values(value_col, ascending=True),
                x=value_col, y=name_col,
                orientation="h",
                title="Importance des variables du modèle"
            )
            fig.update_layout(template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Fichier d'importance des caractéristiques indisponible.")

    st.info(
        "Attention : les performances expérimentales ne garantissent pas "
        "les mêmes résultats sur un réseau réel. Les campagnes utilisées "
        "proviennent d'un environnement de laboratoire contrôlé."
    )

# =========================================================
# 4. ARCHITECTURES DOCKER ET MININET
# =========================================================
elif page == "Architectures":
    st.header("Architectures et environnements de déploiement")

    docker_tab, mininet_tab, comparison_tab = st.tabs([
        "Architecture Docker",
        "Architecture Mininet / SDN",
        "Comparaison"
    ])

    # ---------------- DOCKER ----------------
    with docker_tab:
        st.markdown("### Environnement conteneurisé Docker")
        st.write(
            "Docker permet d'exécuter des applications dans des conteneurs "
            "isolés, avec leurs dépendances et leur configuration."
        )

        docker_nodes = {
            "docker": (2, 2, "Docker Engine"),
            "container1": (0, 0, "Conteneur 1"),
            "container2": (2, 0, "Conteneur 2"),
            "container3": (4, 0, "Conteneur 3")
        }
        docker_edges = [
            ("docker", "container1"),
            ("docker", "container2"),
            ("docker", "container3")
        ]
        fig = architecture_diagram(docker_nodes, docker_edges)
        st.plotly_chart(fig, use_container_width=True)

        st.markdown("#### Conteneurs actuellement actifs")
        if docker_ok:
            if docker_output:
                st.code(docker_output)
            else:
                st.info("Aucun conteneur actif détecté par docker ps.")
        else:
            st.warning(
                "La commande Docker n'est pas accessible depuis le "
                "dashboard. Vérifie Docker et les permissions."
            )
            st.code(docker_output)

        st.markdown("#### Fichiers Compose détectés")
        compose_files = []
        for folder in [BASE, HOME / "sdn_final_project"]:
            if folder.exists():
                for pattern in ("compose.yaml", "compose.yml",
                                "docker-compose.yaml", "docker-compose.yml"):
                    candidate = folder / pattern
                    if candidate.exists():
                        compose_files.append(candidate)

        if compose_files:
            for file in compose_files:
                st.write(str(file))
        else:
            st.info(
                "Aucun fichier Compose trouvé dans les dossiers du projet "
                "recherchés. Le schéma Docker est conceptuel."
            )

        st.caption(
            "Les trois conteneurs du schéma représentent des emplacements "
            "conceptuels, pas des services identifiés. La liste ci-dessus "
            "montre les conteneurs réellement actifs."
        )

    # ---------------- MININET ----------------
    with mininet_tab:
        st.markdown("### Topologie SDN émulée avec Mininet")
        st.write(
            "Mininet crée des hôtes et des commutateurs virtuels "
            "interconnectés. Le commutateur Open vSwitch communique "
            "avec le contrôleur Ryu via OpenFlow."
        )

        nodes = {
            "h1": (0, 1, "h1\nAttaquant\n10.0.0.50"),
            "h2": (0, -1, "h2\nTrafic légitime\n10.0.0.1"),
            "s1": (2, 0, "s1\nOpen vSwitch"),
            "h3": (4, 0, "h3\nServeur\n10.0.0.100"),
            "ryu": (2, 2, "Contrôleur Ryu"),
            "ml": (4, 2, "Service ML\nRandom Forest")
        }
        edges = [
            ("h1", "s1"), ("h2", "s1"), ("s1", "h3"),
            ("ryu", "s1"), ("ryu", "ml")
        ]
        fig = architecture_diagram(nodes, edges, height=500)
        st.plotly_chart(fig, use_container_width=True)

        st.markdown("#### Rôle des composants")
        st.markdown("""
        | Composant | Fonction |
        |---|---|
        | h1 | Génération du trafic d'attaque contrôlé |
        | h2 | Génération du trafic légitime |
        | h3 | Serveur cible |
        | s1 | Commutateur Open vSwitch |
        | Ryu | Contrôle du réseau et application des décisions |
        | Random Forest | Classification du trafic via le service ML |
        | OpenFlow 1.3 | Communication entre le switch et le contrôleur |
        """)

        st.markdown("#### Chaîne de détection et de mitigation")
        st.code(
            "Trafic réseau\n"
            "    ↓\n"
            "Mininet / Open vSwitch\n"
            "    ↓ Packet-In\n"
            "Contrôleur Ryu\n"
            "    ↓ Requête HTTP\n"
            "Service ML — Random Forest\n"
            "    ↓ Prédiction\n"
            "Ryu : décision de sécurité\n"
            "    ↓\n"
            "Règle OpenFlow DROP si attaque confirmée"
        )

    # ---------------- COMPARAISON ----------------
    with comparison_tab:
        st.markdown("### Docker et Mininet : deux rôles complémentaires")

        comparison = pd.DataFrame([
            ["Objectif", "Isoler et exécuter des applications",
             "Émuler un réseau programmable"],
            ["Élément principal", "Conteneur", "Hôte et commutateur virtuels"],
            ["Réseau", "Réseaux virtuels Docker",
             "Liens et topologies Mininet"],
            ["Composants", "Applications et dépendances",
             "h1, h2, h3, s1, contrôleur Ryu"],
            ["Utilisation", "Déploiement logiciel reproductible",
             "Tests SDN, trafic et règles OpenFlow"],
            ["Dans notre projet", "Environnement conteneurisé utilisé",
             "Plateforme de test réseau et de mitigation"]
        ], columns=["Critère", "Docker", "Mininet"])

        st.dataframe(comparison, use_container_width=True, hide_index=True)

        st.markdown("### Vision globale")
        st.code(
            "Environnement d'exécution : Docker (conteneurs logiciels)\n"
            "Environnement réseau : Mininet (topologie SDN)\n"
            "Contrôle réseau : Ryu\n"
            "Classification : Random Forest\n"
            "Mitigation : OpenFlow"
        )

        st.caption(
            "Docker et Mininet répondent à des besoins différents. "
            "Le schéma Mininet représente la topologie SDN actuellement "
            "validée dans les expériences."
        )

# =========================================================
# 5. SUPERVISION
# =========================================================
elif page == "Supervision réseau":
    st.header("Supervision réseau en direct")

    c1, c2, c3 = st.columns(3)
    c1.metric("Service ML", "ACTIF" if service_ok else "INACTIF")
    c2.metric("Règles DROP actuelles", drop_rules if ovs_ok else "N/D")
    c3.metric("Blocages journalisés", blocks)

    st.markdown("### État du service Random Forest")
    if service_ok:
        st.success("Le service de classification répond.")
        st.json(health)
    else:
        st.error("Service ML non joignable sur 127.0.0.1:8765.")

    st.divider()
    st.markdown("### Règles OpenFlow actuelles")
    if ovs_ok:
        st.code(flows or "Aucune règle retournée.")
    else:
        st.warning(
            "Impossible de lire les règles OVS. "
            "Vérifie les permissions sudo."
        )
        st.code(flows)

    st.markdown("### Événements du contrôleur Ryu")
    if ryu_log:
        relevant = [
            line for line in ryu_log.splitlines()
            if any(tag in line for tag in (
                "[PREDICTION", "[DETECTION]", "[CONFIRMATION]",
                "[BLOCAGE ACTIF]", "[BLOCAGE EXPIRE]", "Erreur"
            ))
        ]
        st.code("\n".join(relevant[-70:]) or "Aucun événement.")
    else:
        st.warning("Journal Ryu indisponible.")

    st.caption(
        "Les compteurs sont calculés à partir du journal conservé. "
        "Ils ne représentent pas nécessairement des événements récents."
    )

# =========================================================
# 6. PREUVES
# =========================================================
elif page == "Preuves expérimentales":
    st.header("Preuves et résultats expérimentaux")

    st.markdown("### Bilan de validation")
    bilan = read_text(PROOFS / "bilan_validation.txt")
    st.code(bilan if bilan else "Bilan non disponible.")

    st.markdown("### Preuve historique du blocage OpenFlow")
    drop_history = read_text(
        PROOFS / "blocage_openflow_historique.txt"
    )
    st.code(drop_history if drop_history else "Preuve non disponible.")

    st.markdown("### Détections Ryu")
    detection_proof = read_text(PROOFS / "detections_ryu.txt")
    st.code(detection_proof if detection_proof else "Preuve non disponible.")

    st.markdown("### État du service ML archivé")
    archived_health = read_json(PROOFS / "service_ml_health.json")
    if archived_health:
        st.json(archived_health)
    else:
        st.info("Fichier de preuve non disponible.")

    st.markdown("### Métriques de détection")
    show_table(TABLES / "detection_exacte_random_forest.csv")

# =========================================================
# PIED DE PAGE
# =========================================================
st.divider()
st.caption(
    "SDN Intelligent Security Platform | "
    "Docker | Mininet | Open vSwitch | Ryu | Random Forest"
)
