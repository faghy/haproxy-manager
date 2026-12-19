# plesk-crawl-crowdsec

Alza da 40 a 80 la soglia dei ban «Aggressive Crawl» di CrowdSec sui Plesk.

Lo scenario dell'hub `crowdsecurity/http-crawl-non_statics` banna un IP dopo
40 pagine diverse (non statiche) in pochi secondi sullo stesso host. Il pannello
di Cleitext, aprendo l'editor, fa una ventina di chiamate all'API e poi una per
ogni template: il 16/12 un amministratore di nuovo.ultraflex.it (61 chiamate in
8 secondi) è stato bannato su tutti i siti dietro HAProxy.

## Cosa installa

| File | Cosa fa |
|---|---|
| `/etc/crowdsec/scenarios/dueclic-http-crawl-non_statics.yaml` | copia dello scenario dell'hub con `capacity: 80` |
| `/etc/crowdsec/postoverflows/s01-whitelist/dueclic-crawl-hub-off.yaml` | scarta i ban di `crowdsecurity/http-crawl-non_statics` |

Lo scenario dell'hub e la sua collezione restano installati e non modificati:
`cscli hub upgrade` continua a funzionare e non rimette niente. I file del
pacchetto sono «locali», gli aggiornamenti non li toccano.

## Uso (da root sul Plesk, dalla cartella del pacchetto)

```
./plesk-crawl-crowdsec check
BACKUP_ROOT=/root/backup ./plesk-crawl-crowdsec install   # BACKUP_ROOT facoltativo
./plesk-crawl-crowdsec uninstall     # torna alla soglia dell'hub
```

`install` salva i file di prima, controlla la configurazione (`crowdsec -t`),
verifica che scenario e filtro risultino caricati e solo allora ricarica
CrowdSec; se qualcosa fallisce rimette i file di prima.

## Verifica

- `cscli scenarios list | grep crawl` → `dueclic/http-crawl-non_statics` «local».
- `cscli postoverflows list | grep crawl-hub-off` → «local».
- Nella LAPI centrale (server1) i nuovi ban per crawl arrivano come
  `dueclic/http-crawl-non_statics`; da quel server non ne arrivano più come
  `crowdsecurity/http-crawl-non_statics`.

Provato su una copia della configurazione di server8 (16/12) rigiocando un log:
70 richieste in 7 s → nessun ban (il ban dell'hub è scartato); 130 in 13 s →
ban di `dueclic/http-crawl-non_statics` dopo 99 richieste.

Licenza: GPL-3.0-or-later

## Segnaposto Cleitext (dal 18/12/2026)

`dueclic-cleitext-preview-whitelist.yaml` va in
`/etc/crowdsec/parsers/s02-enrich/` (nome `dueclic/cleitext-preview-whitelist`)
e fa ignorare a CrowdSec i 404 il cui percorso finisce con un segnaposto
`INSERISCI_URL_…` (solo GET, senza query né frammento: aggiungere la parola a un probe
come `/.env?INSERISCI_URL` non basta per sfuggire al ban): sono le
immagini segnaposto non compilate di un blocco Cleitext, che producevano una
raffica di 404 e facevano bannare redattori e visitatori da
`crowdsecurity/http-probing` e dagli scenari di crawl. La causa è corretta in
Cleitext 0.138.2 / Fresco 2.16.1; la whitelist resta come protezione per i
siti non aggiornati. Stesso percorso del file messo a mano su server8: il
pacchetto lo sostituisce (copia nel backup), senza doppioni.

Prova dopo l'installazione (il primo deve risultare whitelisted, il secondo no):

    cscli explain --type nginx --log '1.2.3.4 - - [18/Dec/2026:10:00:00 +0100] "GET /pagina/INSERISCI_URL_FOTO_1 HTTP/2.0" 404 0 "-" "Mozilla/5.0"' | grep -i whitelist
    cscli explain --type nginx --log '1.2.3.4 - - [18/Dec/2026:10:00:00 +0100] "GET /.env?INSERISCI_URL HTTP/2.0" 404 0 "-" "Mozilla/5.0"' | grep -i whitelist
