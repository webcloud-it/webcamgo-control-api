# webcamgo-control-api

API di controllo webcam (reboot, snapshot, PTZ) usata da WebCloud Facile.

## Persistenza della sostituzione guidata

La migrazione `sql/webcam-replacement.sql` definisce il registro privato delle
sostituzioni. L'istanza di collaudo ha un UUID e uno slug propri, per esempio
`poslen-test`, nello schema `webcam_replacement`. Il catalogo pubblico
`webcams2`, le associazioni a encoder e streamer e le tabelle di uptime
rimangono estranei al collaudo. Il client amministrativo legge il riepilogo dalla
vista `webcam_replacement.status`.

- `begin_test` crea o riprende la pratica. `configure_test` salva gli
  endpoint di ufficio e di destinazione, i riferimenti alle credenziali, i dati
  identificativi e gli eventuali riferimenti ai profili tecnici da cambiare.
  Richiede il modello già censito. Ogni modifica invalida le prove precedenti.
- `record_probe` riceve gli esiti di un servizio interno. Le fasi `lab` e
  `site` richiedono connettività, ONVIF, RTSP e snapshot. Sui percorsi VPN
  servono anche VPN e MikroTik. La prova in sito deve risalire agli ultimi
  15 minuti. Le prove sono vincolate alla revisione e al seriale del candidato.
- `activate` è il comando di conferma. Ripete i controlli sui conflitti, aggiorna
  in una transazione i campi tecnici della webcam originale e la lascia in
  attesa del riscontro sui servizi attivi. Dettagli o accesso condivisi bloccano
  l'operazione. Le credenziali precedenti necessarie al ripristino vengono
  cifrate dalla Control API soltanto a partire dall'attivazione.
- `complete` richiede la prova `live` di streaming e snapshot sull'originale
  e poi rimuove l'istanza privata e le sue prove. Conserva l'esito finale e il
  registro per `rollback`. `discard_test` libera una bozza annullata o la
  preparazione rimasta dopo un ripristino. Le verifiche rispettano le
  pianificazioni attive. Quando lo snapshot pubblico è disabilitato, la prova
  usa uno snapshot privato della webcam originale.

### API per Facile

Applicare anche `sql/webcam-replacement-vpn-reservations.sql` e
`sql/webcam-replacement-cutover.sql` nell'ambiente di test. Le migrazioni mantengono lo schema privato. Il backend richiede un ruolo
PostgreSQL dedicato con accesso allo schema e alle operazioni di catalogo
necessarie, mentre i servizi pubblici conservano i permessi esistenti.

`/v1/replacements` richiede un bearer nominativo Auth0 per il destinatario
dell'API e lo scope `manage:webcam-replacements`. L'attivazione richiede
anche `activate:webcam-replacements` ed è disabilitata di default.

| Variabile | Funzione |
| --- | --- |
| `WEBCAM_REPLACEMENT_ISSUER`, `WEBCAM_REPLACEMENT_AUDIENCE` | Identità e destinatario Auth0 |
| `WEBCAM_REPLACEMENT_DATABASE_URL` | Connessione del backend allo schema privato |
| `WEBCAM_REPLACEMENT_PROBE_CIDRS` | CIDR IPv4 degli apparati raggiungibili dal backend |
| `WEBCAM_REPLACEMENT_LAB_CIDRS`, `WEBCAM_REPLACEMENT_SITE_CIDRS` | Reti distinte per gli endpoint camera in ufficio e sul posto |
| `WEBCAM_REPLACEMENT_VPN_CIDRS`, `WEBCAM_REPLACEMENT_ROUTER_PORT` | Rete VPN e porta REST MikroTik |
| `WEBCAM_REPLACEMENT_FFMPEG` | Binario per decodificare l'RTSP, predefinito `ffmpeg` |
| `WEBCAM_REPLACEMENT_ENCODERS`, `WEBCAM_REPLACEMENT_ENCODER_TOKEN` | Origin interni e token di ricarica Westlake |
| `WEBCAM_REPLACEMENT_ACTIVATION_ENABLED` | Abilitazione esplicita dopo il preflight |
| `WEBCAM_REPLACEMENT_ROLLBACK_KEY` | Chiave applicativa di 32 byte in base64url, conservata sul server Control API per il ripristino |

Il frontend usa `VITE_WEBCAM_REPLACEMENT_API` (base senza `/v1`) e
`VITE_WEBCAM_REPLACEMENT_AUDIENCE` (stesso destinatario del backend).

Il runtime delle sonde deve avere egress limitato alle reti degli apparati
e accesso all'emittente Auth0 e al database. L'allowlist applicativa valida
la destinazione iniziale. La rete di prova deve essere raggiungibile dalla
Control API. Le credenziali inserite per il collaudo viaggiano nel corpo
delle richieste protette e vanno reinserite dopo un ricaricamento. Gli
esiti e la configurazione sono persistenti.

L'anteprima RTSP decodifica un campione di quattro secondi. JPEG e MP4 vengono
restituiti direttamente in una risposta privata con `no-store`. Facile usa URL
blob e li revoca alla chiusura dell'anteprima o al cambio di pratica. I servizi
pubblici non ricevono righe o file di collaudo. Il worker persistente ricarica
Westlake e chiama `complete` dopo riscontri positivi di streaming e snapshot
sull'originale. Il [piano di rilascio](ops/webcam-replacement-release.md)
documenta i preflight, i servizi coinvolti e il ripristino.

Il test usa uno schema sintetico. Eseguirlo con `psql -X -d <db-di-test-vuoto> -f test/webcam-replacement.sql`
su un database locale usa e getta. Il test copre le tre topologie, l'isolamento,
il trasferimento, il ripristino e la pulizia dopo esito positivo.

`node --test test/replacement-api.test.js` verifica l'accesso alle anteprime
con JWT sintetici e una webcam HTTP locale. Per includere un feed RTSP
sintetico, impostare `WEBCAM_TEST_RTSP_PORT` e `WEBCAM_TEST_FFMPEG` e
pubblicare un feed H.264 locale sul percorso `/fixture`.
