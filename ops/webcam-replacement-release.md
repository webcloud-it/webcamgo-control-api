# Piano di rilascio · Sostituzione webcam in Facile

## Candidati e perimetro

Rilasciare insieme i candidati dei tre repository locali. Facile gestisce il
wizard e lo stato dell'operazione. La Control API coordina le sonde, la
transazione e il ripristino. Westlake Encoder ricarica il solo flusso assegnato
all'UUID dell'originale. I servizi pubblici HLS e snapshot sono oggetto di
verifica e continuano a usare i rispettivi indirizzi e lo slug originale.

Il collaudo di questo incremento usa PostgreSQL, emittente JWT, apparati SOAP,
RTSP, HLS e risposte snapshot locali. Poslen è il primo collaudo su apparato
reale, da autorizzare separatamente dall'installazione dei componenti.

## Preflight

1. Verificare nello schema di destinazione colonne e relazioni di
   `webcams2`, `webcam_details`, `webcam_access`, `webcam_hardware`,
   `webcam_software`, `encoders` ed `encoders_webcams`. Verificare che gli
   hostname effettivi corrispondano alle assegnazioni di Westlake. Accertare
   che i ruoli pubblici di Directus e Hasura non espongano lo schema
   `webcam_replacement`. Preparare un ruolo privato dedicato per la Control
   API, con i permessi di lettura e scrittura necessari ai comandi e senza
   assegnarlo all'utente browser.
2. Indicare distintamente i CIDR IPv4 degli endpoint camera raggiungibili
   in ufficio e sul posto. L'API respinge indirizzi che ricadono in entrambe
   le reti e un indirizzo d'ufficio non è un bersaglio di attivazione.
   Preparare una rotta di collaudo anche quando il nuovo MikroTik prova il
   proprio tunnel VPN in ufficio. Verificare connettività, ACL di uscita,
   VPN e identità RouterOS. Lasciare disponibile il percorso precedente
   fino alla verifica finale.
3. Su una webcam di collaudo autorizzata, verificare che la playlist effettiva
   esponga una sequenza crescente e segmenti nuovi decodificabili.
   La Control API accetta la variante sullo stesso origin oppure il
   passaggio attestato da `https://live.webcamgo.com` a
   `https://s1.cloud.webcamgo.com/webcam/<slug>/video.m3u8`. Init e segmenti
   dell'edge restano nella directory dello stesso slug. Sono supportati
   segmenti interi MPEG-TS o fMP4 con init separato. I redirect restano
   disabilitati per master, variante, init e segmenti.
   Per snapshot abilitati, verificare che `Last-Modified` indichi l'ora di
   aggiornamento dell'oggetto all'origine e che la cadenza rientri nella
   finestra configurata. Se la pubblicazione snapshot è disabilitata,
   verificare il renderer Leash privato. Attestare l'allineamento degli
   orologi di Control API e servizio snapshot. Definire una fascia in cui lo
   streaming è previsto dalla pianificazione e la telecamera precedente è
   disponibile per il ripristino.

## Ordine di rilascio, dopo approvazione

1. Sul database, applicare una volta e nell'ordine le migrazioni da aggiungere
   al registro dell'ambiente:
   - [webcam-replacement.sql](../sql/webcam-replacement.sql)
   - [webcam-replacement-vpn-reservations.sql](../sql/webcam-replacement-vpn-reservations.sql)
   - [webcam-replacement-cutover.sql](../sql/webcam-replacement-cutover.sql)
2. Aggiornare solo gli encoder Westlake assegnati agli impianti abilitati.
   Configurare `WESTLAKE_RELOAD_PORT`, `WESTLAKE_RELOAD_BIND` e
   `WESTLAKE_RELOAD_TOKEN` nella rete interna. Esporre l'endpoint alla sola
   Control API. Se l'aggiornamento dell'immagine dell'encoder è su singola
   replica, pianificare la breve interruzione iniziale del servizio. Durante
   una sostituzione l'endpoint riavvia soltanto l'UUID richiesto.
3. Aggiornare la Control API con FFmpeg. Configurare connessione PostgreSQL
   privata, Auth0 e scope nominativi già documentati. Configurare
   `WEBCAM_REPLACEMENT_ENCODERS` come oggetto JSON da hostname Westlake
   a origin interno e `WEBCAM_REPLACEMENT_ENCODER_TOKEN` con il token
   corrispondente. Impostare `WEBCAM_REPLACEMENT_PROBE_CIDRS`,
   `WEBCAM_REPLACEMENT_LAB_CIDRS`, `WEBCAM_REPLACEMENT_SITE_CIDRS` e,
   per i tunnel, `WEBCAM_REPLACEMENT_VPN_CIDRS`.
   Gli origin di verifica predefiniti sono
   `https://live.webcamgo.com/` e `https://snapshot.webcamgo.com/`;
   si possono impostare esplicitamente con
   `WEBCAM_REPLACEMENT_STREAM_BASE` e `WEBCAM_REPLACEMENT_SNAPSHOT_BASE`.
   Il timeout di verifica è `WEBCAM_REPLACEMENT_LIVE_TIMEOUT_SECONDS`,
   180 secondi di default. Mantenere
   `WEBCAM_REPLACEMENT_ACTIVATION_ENABLED=false` durante i primi riscontri.
   Configurare una chiave applicativa dedicata di 32 byte in base64url
   in `WEBCAM_REPLACEMENT_ROLLBACK_KEY`. Custodirla nella configurazione
   protetta della Control API e conservarla finché servono le pratiche
   per le quali è stato cifrato il ripristino.
4. Aggiornare Facile con l'origin della Control API e la stessa audience.
   Verificare le tre nuove installazioni e la quarta procedura. Accertare
   che un'anteprima privata richieda un operatore autorizzato anche con
   UUID e slug noti. Verificare che nessun reload, input Westlake o URL
   pubblico venga preparato per lo slug di test.
5. Abilitare l'azione definitiva solo dopo il preflight e l'autorizzazione
   al collaudo. In sito l'operatore conferma l'installazione fisica. Il backend
   verifica il seriale, applica la configurazione e chiede a Westlake
   fotogrammi della nuova sorgente. Il collaudo termina dopo un segmento
   HLS nuovo e decodificabile sull'originale e uno snapshot fresco sul servizio
   effettivo. Per snapshot pubblici disattivati usa la lettura e il rendering
   privati dell'originale. Il registro conserva l'esito e vengono rimossi
   l'istanza privata, le prove di banco e la relativa prenotazione locale.
   Anteprime e clip non persistono. L'identità VPN promossa resta assegnata.
   Dopo una prenotazione, la pratica richiede che quel profilo venga
   trasferito. Se si cambia apparato dopo averlo configurato, occorre
   riconciliare il profilo e l'inventario prima di avviare un'altra pratica.

## Ripristino

- Il timeout o il comando **Ripristina configurazione precedente** attiva
  il ripristino transazionale e la ricarica mirata. Se l'apparato precedente
  è scollegato, ricollegarlo e scegliere **Riprendi il ripristino** in Facile.
  La verifica del ripristino controlla nuovamente HLS e snapshot. La pratica
  privata viene conservata in caso di esito negativo.
- Per interrompere il rollout disabilitare le nuove attivazioni, mantenere
  il worker e gli endpoint Westlake finché le operazioni in corso sono
  concluse o ripristinate, quindi ripristinare le revisioni precedenti di
  Facile, Control API ed encoder secondo la finestra autorizzata.
  Conservare migrazioni e registro per rendere possibile il ripristino di
  eventuali operazioni già iniziate.
