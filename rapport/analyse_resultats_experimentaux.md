# Analyse des résultats expérimentaux

## 1. Description du dataset

Le dataset contient 5 243 paquets réseau, 15 colonnes,
8 caractéristiques utilisées par les modèles et 4 classes.
Il est constitué de 18 captures PCAP réparties sur 3 campagnes.
Aucune valeur manquante n'a été détectée.

Répartition :
- Benign : 3 413 paquets
- Controlled SYN : 900 paquets
- Controlled ICMP : 600 paquets
- Controlled UDP : 330 paquets

## 2. Protocole d'évaluation

Une validation Leave-One-Campaign-Out (LOCO) a été réalisée.
À chaque fold, deux campagnes servent à l'entraînement et
la troisième à l'évaluation.

Les trois campagnes ont ainsi été utilisées successivement
comme campagnes de test.

## 3. Comparaison des modèles

Decision Tree et Random Forest obtiennent les meilleurs
résultats : accuracy, précision macro, rappel macro et F1 macro
égaux à 100 % dans cette validation.

KNN obtient un F1 macro moyen d'environ 99,84 %.
SVM obtient environ 98,52 %.
XGBoost obtient environ 92,20 % selon la moyenne des folds.

Random Forest est retenu pour le déploiement conformément
au choix d'algorithme demandé dans le sujet.

## 4. Détection des attaques

Sur les trois folds LOCO :
- SYN : 900 observations testées, 900 détectées.
- ICMP : 600 observations testées, 600 détectées.
- UDP : 330 observations testées, 330 détectées.

Total : 1 830 observations d'attaque correctement classifiées
sur 1 830, soit un rappel global de 100 %.

Aucune observation bénigne n'a été classifiée comme attaque
dans ces tests.

## 5. Déploiement SDN

Le modèle Random Forest est intégré à un service de prédiction
accessible au contrôleur Ryu.

Lors du test SYN dans Mininet, Ryu a détecté le trafic suspect
et une règle OpenFlow DROP a été installée sur le switch.

Le test hping3 a présenté 74 % de pertes de paquets.
Ce résultat constitue une preuve de filtrage effectif, mais
ne doit pas être présenté comme un blocage de 100 % des paquets.

Le trafic légitime ICMP entre h2 et le serveur a continué
à fonctionner pendant le test.

## 6. Limites et généralisation

Les résultats doivent être interprétés dans le cadre du
laboratoire expérimental utilisé.

Les trois campagnes reposent sur des scénarios contrôlés
et des conditions de génération similaires. Elles ne suffisent
pas à démontrer une généralisation à tous les réseaux réels.

Les limites principales sont :
- Nombre limité de campagnes et de captures.
- Variété limitée des scénarios d'attaque.
- Environnement Mininet contrôlé.
- Adresses IP et port cible prédéfinis.
- Absence de validation sur un réseau réel indépendant.
- Différences possibles entre les caractéristiques extraites
  hors ligne et celles calculées en temps réel.

Une évaluation complémentaire sur des captures externes,
des topologies différentes et des attaques variées serait
nécessaire pour confirmer la généralisation du modèle.

## 7. Conclusion

Les expérimentations démontrent la faisabilité d'une chaîne
de détection par apprentissage automatique intégrée à un
environnement SDN Mininet/Ryu, avec classification du trafic
et installation dynamique de règles OpenFlow de blocage.

Les performances obtenues sont excellentes sur le dataset
et les campagnes évaluées. Elles doivent néanmoins être
confirmées dans des environnements plus variés.
