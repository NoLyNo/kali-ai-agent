# AGENTS.md — Agents de KALI AI NETWORK SECURITY AGENT

14 agents spécialisés, chargés à la demande (import différé pour rester sous 8 Go de RAM) et pilotés par un orchestrateur unique.

## Contrat de message

```python
AgentMessage { task_id, trace_id, source, target, action, payload, actor }
AgentResult  { agent, status: "ok" | "denied" | "error", data, error, events }
```

Chaque dispatch crée une `Task` et un `AgentRun` (trace_id, durée, entrée/sortie) et une entrée du journal d'audit.

## Catalogue

| Agent | Actions | Domaine |
|---|---|---|
| NetworkDiscoveryAgent | discover | Découverte réseau |
| NetworkScannerAgent | scan | Ports/services |
| VulnerabilityAnalysisAgent | correlate, sync_feeds, import_cves, set_status | Vulnérabilités |
| ConfigurationAuditAgent | backup, audit_config | Configurations |
| NetworkMonitoringAgent | probe, snapshot | Supervision |
| ThreatDetectionAgent | evaluate | Détection |
| AISecurityAdvisor | advise, chat | Assistant IA |
| ReportingAgent | generate | Rapports |
| KnowledgeAgent | ingest, search | RAG |
| NetworkArchitectAgent | analyze_topology, plan_segmentation | Architecture |
| FirewallSecurityAgent | analyze_exposure, audit_saved_config | Pare-feu |
| ActiveDirectorySecurityAgent | analyze_export | Active Directory |
| IncidentResponseAgent | triage | Réponse à incident |
| ComplianceAgent | evaluate | Conformité |

## Règles

- Aucune action hors de la liste blanche `AUTHORIZED_AGENT_ACTIONS` (backend/agents/orchestrator.py).
- Aucun agent n'exécute de commande arbitraire : les outils passent par l'exécuteur contrôlé (whitelist, validation, `shell=False`, timeouts, limites).
- Toute opération réseau est vérifiée contre `AUTHORIZED_NETWORKS` côté serveur.
- Tout résultat provient de données réelles ; l'indisponibilité est déclarée, jamais simulée.
