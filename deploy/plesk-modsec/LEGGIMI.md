# ModSecurity dei Plesk → CrowdSec → HAProxy

I server Plesk bloccano con ModSecurity (regole Comodo CWAF su Apache) le
richieste d'attacco. Questo pacchetto fa arrivare quei blocchi a CrowdSec:
chi si fa bloccare 5 volte in circa 10 minuti viene bannato su HAProxy
(crowdsec.map), quindi su tutti i siti di tutti i server.

Sostituisce l'inoltro fail2ban → haproxy-gateway → banned.map, che gli
aggiornamenti di Plesk cancellano (`jail.d/zz-haproxy-gateway.local`).

## Perché regge agli aggiornamenti

- Scrive solo tre file propri sotto `/etc/crowdsec`. Plesk non li tocca.
- Parser e scenario sono «locali»: `cscli hub upgrade` e gli aggiornamenti
  del pacchetto crowdsec li lasciano dove sono.
- Non dipende da fail2ban né da file di configurazione di Plesk.
- Il parser dell'hub `crowdsecurity/modsecurity` legge `/var/log/modsec_audit.log`
  ma su Plesk non riconosce nessuna riga. Questo invece legge gli `error_log`
  di Apache dei vhost, dove ModSecurity scrive una riga per ogni blocco.

## File

| File nel pacchetto | Dove va |
|---|---|
| `dueclic-plesk-modsecurity.yaml` | `/etc/crowdsec/parsers/s01-parse/` |
| `dueclic-plesk-modsecurity-deny.yaml` | `/etc/crowdsec/scenarios/` |
| (generato) | `/etc/crowdsec/acquis.d/plesk-modsecurity.yaml` |
| `esempio.log` | solo per la prova di `install` |

- Il parser riconosce solo `ModSecurity: Access denied`. Le righe
  `ModSecurity: Warning.` non bloccano e non contano.
- Lo scenario fa scattare il ban a 5 blocchi dallo stesso IP prima che il
  secchio si svuoti (un evento ogni 2 minuti), come il jail `plesk-modsecurity`
  di fail2ban (maxretry 5, findtime 600). La durata del ban è quella dei
  profili CrowdSec (4 ore).
- L'IP è quello reale del visitatore: i Plesk dietro HAProxy hanno
  mod_remoteip (in `[client …]` la porta risulta `:0`).

## Uso, sul server Plesk, da root

```
./plesk-modsec-crowdsec check       # stato, non modifica niente
./plesk-modsec-crowdsec install     # installa o aggiorna, si può ripetere
./plesk-modsec-crowdsec uninstall   # toglie i tre file
```

Cosa fa `install`:

1. Copia `acquis.yaml`, `acquis.d/` e i file del pacchetto già presenti in
   `/var/backups/plesk-modsec-crowdsec/<data>-plesk-modsec-crowdsec/`
   (un'altra cartella con `BACKUP_ROOT=/percorso ./plesk-modsec-crowdsec install`).
2. Installa i file e genera l'acquisizione con i log che esistono sul server.
3. Prova il parser con `cscli explain` sull'ultima riga «Access denied» vera
   del server; se non ce n'è, usa `esempio.log`. Deve riconoscerla e passarla
   allo scenario.
4. Controlla la configurazione con `crowdsec -t`.
5. Solo se tutto va bene ricarica CrowdSec. Altrimenti rimette i file di
   prima e non ricarica.
6. Se l'acquisizione rotta di `modsec_audit.log` sta in un file di
   `acquis.d` tutto suo, lo sposta nel backup. Se è insieme ad altro, lo
   segnala: va tolta a mano.

## Dove si vede

In haproxy-manager, scheda CrowdSec, sezione «ModSecurity dei Plesk»:

- server per server, se il pacchetto è installato (dalla LAPI, che conosce
  parser e scenari di ogni agent), l'ultimo contatto dell'agent e quanti
  avvisi ci sono stati in 24 ore, 7 giorni e 30 giorni;
- le regole più frequenti, i siti più colpiti e gli ultimi avvisi, con IP,
  sito, percorso e regola.

Lo storico di 30 giorni sta su server1, in `/var/lib/crowdsec-panel/`. Lo
aggiorna il timer `crowdsec-panel-modsec` ogni 30 minuti, perché la LAPI
tiene al massimo 5000 avvisi, cioè poche ore.

Un server con il pacchetto installato ma senza avvisi da 7 giorni è
segnalato: va controllato con `check`, ModSecurity potrebbe essere spento.

## Licenza

GPL-3.0-or-later © Faghy
