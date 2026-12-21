# plesk-jetpack-xmlrpc

Lascia passare gli IP di Jetpack (WordPress.com) su `xmlrpc.php` nei siti dove
è attiva la misura «Block access to xmlrpc.php» del WP Toolkit di Plesk. Per
tutti gli altri `xmlrpc.php` resta chiuso.

Jetpack, e i plugin che contengono la sua connessione (per esempio WooCommerce
Payments con `automattic/jetpack-connection`), chiamano
`xmlrpc.php?for=jetpack` dai server di WordPress.com. Con la misura attiva
ricevono 403 e la connessione si rompe. È il caso di luce-edizioni.it su
server9, il 21/12.

## Prima di installare: serve?

```
./plesk-jetpack-xmlrpc check
```

Il comando non modifica niente e mostra:
- i siti con la misura attiva, il modo in cui servono PHP (Apache, riconosciuto
  da `proxy_pass "https://…:7081"`, oppure PHP-FPM da nginx) e se hanno già
  l'eccezione;
- se nginx prende l'IP reale solo da HAProxy (`set_real_ip_from`);
- dai log dei siti, le richieste a `xmlrpc.php` degli ultimi 7 giorni: 403 e
  2xx, separati tra IP Jetpack e gli altri. Legge anche i log ruotati
  (`.processed*` e `.gz`). Con PHP via Apache legge sia `proxy_access_ssl_log`
  (nginx, l'unico che vede i 403 della misura) sia `access_ssl_log` (Apache,
  spesso l'unico con lo storico); dei due prende il valore più alto, perché
  una richiesta passata ad Apache compare in tutti e due;
- la riga `SERVE:`. Vale «sì» se un sito con la misura ha respinto IP Jetpack;
- la riga `DA PROPORRE:`. Elenca i siti senza la misura con almeno 100 risposte
  2xx a `xmlrpc.php` da IP non Jetpack, probabile forza bruta. Lì si può
  proporre al cliente di attivare la misura: l'eccezione segue da sola.

Il pacchetto va installato solo sui server dove `check` dice che serve, o dove
ci sono siti con la misura e Jetpack o WooCommerce Payments.

## Cosa installa

| File | Cosa fa |
|---|---|
| `/usr/local/sbin/plesk-jetpack-xmlrpc` | lo script |
| `/etc/systemd/system/plesk-jetpack-xmlrpc.{service,timer}` | ogni giorno verso le 04:30: `sync` |
| `/var/lib/plesk-jetpack-xmlrpc/ips.txt` | elenco attuale (CIDR IPv4) |
| `/etc/nginx/dueclic/jetpack-allow.inc` | `allow` per ogni rete dell'elenco, poi `deny all` |
| `/etc/apache2/dueclic/jetpack-xmlrpc.conf` | `<If>` su `/xmlrpc.php` con `Require ip …` |
| `/etc/dueclic/jetpack-xmlrpc-extra.txt` | reti in più, scritte a mano (vuoto all'inizio) |
| `/etc/dueclic/jetpack-xmlrpc-esclusi.txt` | domini da non toccare (vuoto all'inizio) |

Su ogni sito con la misura attiva aggiunge alla fine dei file un blocco tra
`# BEGIN dueclic plesk-jetpack-xmlrpc` e `# END dueclic plesk-jetpack-xmlrpc`.
Il resto dei file non viene toccato:

- **PHP via Apache:**
  - `conf/vhost_nginx.conf` contiene `location = /xmlrpc.php` con l'elenco e
    `proxy_pass` verso lo stesso indirizzo Apache del `location /` di Plesk:
    `127.0.0.1:7081` oppure `IP_del_sito:7081` (server4). Se Apache ha i
    VirtualHost legati all'IP, un altro indirizzo porterebbe al vhost
    sbagliato. La `location =` vince su `location ~* xmlrpc.php { deny all; }`
    del WP Toolkit;
  - `conf/vhost.conf` e `conf/vhost_ssl.conf` includono `jetpack-xmlrpc.conf`.
    Ci vuole `<If>`: un `<Files xmlrpc.php>` perde contro quello del WP Toolkit.
- **PHP-FPM servito da nginx:** `conf/vhost_nginx.conf` contiene
  `location = /xmlrpc.php` con l'elenco e `fastcgi_pass` al socket del sito,
  preso da `conf/nginx.conf`. Questo caso ha la precedenza: con «PHP servito
  da nginx» Plesk mette anche un `location /` verso Apache (:7081) per il
  resto, ma i `.php` vanno all'FPM, e così anche `xmlrpc.php` (server4).

Il pacchetto salta, e lo segnala, i siti che hanno già regole su `xmlrpc` fatte
a mano fuori dal blocco. Le righe `include …jetpack-xmlrpc-apache.inc;` e
`Include …jetpack-xmlrpc.conf` messe a mano (come su server9 il 21/12) vengono
riconosciute e sostituite dal blocco. Il vecchio file
`/etc/nginx/dueclic/jetpack-xmlrpc-apache.inc` resta inutilizzato fino a
`uninstall`, che lo toglie.

## Uso

```
./plesk-jetpack-xmlrpc check
BACKUP_ROOT=/root/backup-claude ./plesk-jetpack-xmlrpc install   # BACKUP_ROOT facoltativo (predefinito /var/backups/plesk-jetpack-xmlrpc)
plesk-jetpack-xmlrpc sync        # a mano, per esempio dopo aver attivato la misura su un sito
plesk-jetpack-xmlrpc uninstall   # toglie l'eccezione da tutti i siti, il timer e i file comuni
```

- `sync` aggiorna l'elenco. Poi aggiunge l'eccezione ai siti dove la misura è
  attiva e la toglie da quelli dove non lo è più. Se un cliente revoca la
  misura, `xmlrpc.php` torna aperto come prima, senza il nostro `deny`.
- Per ogni sito modificato:
  - copia dei tre file;
  - `plesk sbin httpdmng --reconfigure-domain`;
  - `nginx -t` e `apachectl -t`;
  - controllo che `nginx.conf` includa `vhost_nginx.conf`.

  Se qualcosa fallisce rimette i file di prima e riconfigura di nuovo.
- `update-ips` scarica `https://jetpack.com/ips-v4.txt`:
  - ogni riga deve essere un CIDR IPv4 valido e non più largo di /9;
  - l'elenco deve avere tra 3 e 64 reti;
  - se qualcosa non va tiene l'elenco attuale, oppure la copia del pacchetto.

  Il nuovo elenco entra solo se `nginx -t` e `apachectl -t` passano, poi
  nginx e Apache vengono ricaricati. Jetpack non pubblica un elenco IPv6:
  `ips-v6.txt` risponde 404.

## Sicurezza

- Il filtro è sempre sull'IP, mai sull'user agent. Su server9, delle 1.110
  richieste a `xmlrpc.php` con user agent «Jetpack» o «WordPress.com», solo 1
  veniva da un IP Jetpack.
- L'IP che vedono nginx e Apache è quello reale solo perché nginx lo prende
  da `X-Real-IP` e soltanto dagli IP di HAProxy (`set_real_ip_from`). `check`
  avvisa se manca, perché l'eccezione non funzionerebbe. Avvisa anche se
  accetta qualsiasi origine, perché un header falso aprirebbe `xmlrpc.php`.
- Davanti c'è anche Cloudflare. Sulle zone gestite da noi, la regola WAF
  «WordPress xmlrpc.php bloccato (tranne Jetpack AS2635)» blocca
  `xmlrpc.php` a tutti tranne Automattic. Al 21/12 è attiva su 104 zone e
  assente su 68. Per un sito su una zona con la regola, una rete messa
  nell'elenco extra non basta: va cambiata anche la regola su Cloudflare.

## Altri servizi che usano xmlrpc.php (controllo del 21/12)

| Servizio | Usa xmlrpc.php? | IP pubblicati | Nell'elenco? |
|---|---|---|---|
| Jetpack / WordPress.com, WooCommerce Payments | sì (`?for=jetpack`) | sì, `jetpack.com/ips-v4.txt` | sì |
| ManageWP (GoDaddy) | no: il plugin Worker usa un canale suo | sì, nella sua documentazione | no |
| MainWP | no: dichiara di non usare XML-RPC con i siti figli | — | no |
| App WordPress e WooCommerce per smartphone | sì per i siti self-hosted (WooCommerce: solo per riconoscere il sito, l'accesso è via REST) | no: sono gli IP dei telefoni | non si può: se il cliente usa l'app, niente misura su quel sito |
| Pingback e trackback | sì | no | no: chiuderli è uno degli scopi della misura |

Nei log di server9 (14–21/12) i 403 su `xmlrpc.php` da IP non Jetpack sono
prove fatte a mano, forza bruta e user agent «Jetpack» falsi. Nessun servizio
legittimo riconoscibile. Il comando `check` mostra i 10 IP e user agent più
frequenti, così il controllo si può rifare su ogni server.
