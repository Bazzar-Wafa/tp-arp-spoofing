# TP Sécurité Réseau : ARP Spoofing & Mitigation (DHCP Snooping / DAI)

Travail pratique réalisé à l'EMI (Réseaux & Télécoms, option Cybersécurité) sur GNS3 + VMware Workstation.

## Objectif
Reproduire une attaque ARP Spoofing (Man-in-the-Middle) dans un environnement virtualisé, puis la neutraliser avec **DHCP Snooping** et **Dynamic ARP Inspection (DAI)** sur un switch Cisco L2.

## Topologie
- **PC1 (VPCS)** : victime, client DHCP
- **vIOS-L2** : switch Cisco L2, passerelle et serveur DHCP (SVI Vlan1, 192.168.2.1/24)
- **Machine attaquante** : Kali Linux (Partie 1) ou Windows 10 (Partie 2)

## Contenu
| Partie | Attaquant | Outils | Résultat |
|---|---|---|---|
| 1 | Kali Linux | Ettercap | Poisoning réussi, puis bloqué par DAI |
| 2 | Windows 10 | Python/Scapy + CommView | Poisoning réussi, puis bloqué par DAI |

## Résultats clés
- Avant protection : la MAC de la passerelle (192.168.2.1) dans la table ARP de PC1 est remplacée par celle de l'attaquant.
- Après activation de DHCP Snooping + DAI : la MAC légitime est conservée, même si l'attaque reste active.
- Le switch journalise les paquets rejetés (`%SW_DAI-4-DHCP_SNOOPING_DENY`).
- La protection agit au niveau protocolaire : elle est indépendante de l'outil et de l'OS de l'attaquant.

## Configuration de défense
```
ip dhcp snooping
ip dhcp snooping vlan 1
ip arp inspection vlan 1
```

## Rapport complet
📄 [Rapport_TP_ARP_POISONING_Wafa_Bazzar.pdf](rapport/Rapport_TP_ARP_POISONING_Wafa_Bazzar.pdf)

## ⚠️ Avertissement
Ce dépôt est strictement pédagogique. Les manipulations ont été réalisées dans un laboratoire isolé et virtualisé. Ne reproduisez jamais ces attaques sur un réseau sans autorisation écrite.

## Auteure
**Wafa Bazzar** : étudiante ingénieure, EMI Rabat · [GitHub](https://github.com/Bazzar-Wafa)
