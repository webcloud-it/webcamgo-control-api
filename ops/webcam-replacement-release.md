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
   `webcam_replacement` o accessi temporanei. Verificare la creazione per ID
   mediante il client Directus esistente. Provare il collegamento Hasura
   della Control API con una query in sola lettura.
2. Limitare le sonde alle reti degli apparati già instradate. Verificare
   connettività, ACL di uscita, VPN e identità RouterOS. Lasciare disponibile
   il percorso precedente fino alla verifica finale. La conferma esplicita
   dell'installazione fisica è obbligatoria anche sui tunnel già raggiungibili.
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
3. Aggiornare la Control API con FFmpeg. Riutilizzare Hasura e impostare
   l'emittente e il client Auth0 esistenti di Facile. Configurare
   `WEBCAM_REPLACEMENT_ENCODERS` come oggetto JSON da hostname Westlake
   a origin interno e `WEBCAM_REPLACEMENT_ENCODER_TOKEN` con il token
   corrispondente. Impostare `WEBCAM_REPLACEMENT_PROBE_CIDRS`,
   e, per i tunnel, `WEBCAM_REPLACEMENT_VPN_CIDRS`.
   Gli origin di verifica predefiniti sono
   `https://live.webcamgo.com/` e `https://snapshot.webcamgo.com/`;
   si possono impostare esplicitamente con
   `WEBCAM_REPLACEMENT_STREAM_BASE` e `WEBCAM_REPLACEMENT_SNAPSHOT_BASE`.
   Il timeout di verifica è `WEBCAM_REPLACEMENT_LIVE_TIMEOUT_SECONDS`,
   180 secondi di default. Se il flusso HLS avanza ed è decodificabile mentre
   manca lo snapshot pubblico, il termine si estende fino a
   `WEBCAM_REPLACEMENT_SNAPSHOT_TIMEOUT_SECONDS` secondi dall'inizio della fase
   (420 di default, da 45 a 1800, mai meno del termine già accordato).
   Verificare che il periodo reale di Eastwind più il tempo di acquisizione
   e pubblicazione rientrino in questa finestra. Un JPEG privato non prova
   che sia aggiornato anche quello pubblico. Mantenere
   `WEBCAM_REPLACEMENT_ACTIVATION_ENABLED=false` durante i primi riscontri.
4. Aggiornare Facile con l'origin della Control API.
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
   l'istanza privata, il record Directus di collaudo, le prove di banco e la
   relativa prenotazione locale. Il record di ripristino resta privato per
   consentire il ritorno alla configurazione precedente.
   Anteprime e clip non persistono. L'identità VPN promossa resta assegnata.
   Dopo una prenotazione, la pratica richiede che quel profilo venga
   trasferito. Se si cambia apparato dopo averlo configurato, occorre
   riconciliare il profilo e l'inventario prima di avviare un'altra pratica.

## Aggiornamento di installazioni con monitoraggio condiviso

1. A procedure ferme o in preparazione applicare una volta
   `sql/webcam-replacement-reopen.sql` dopo le migrazioni precedenti. Tenere
   la tabella e la funzione nello schema privato senza tracciarle in Hasura.
2. Aggiornare la Control API, poi lo status checker e Facile. Il checker
   utilizza il token del monitoraggio condiviso e la porta REST indicata
   dalla Control API solo per la configurazione sostituita ancora identica.
   La porta Winbox e il comportamento delle altre installazioni restano invariati.
3. Prima della conferma verificare il JPEG pubblico, la data di modifica e il
   controllo sulla porta attesa. Il ripristino di un tentativo non riuscito
   riapre la stessa prova, anche se la vecchia webcam resta scollegata.
   Richiede nuovi controlli sul posto e una nuova conferma. Un conflitto
   di configurazione blocca il riuso. Rimane disponibile il recupero manuale.
4. Per tornare alle versioni precedenti attendere che le verifiche attive
   terminino, ripristinare Facile e checker, poi la Control API. Mantenere
   lo storico privato. Le versioni precedenti possono ignorare la migrazione.

## Ripristino

- Il timeout del live o il comando **Ripristina configurazione precedente** attiva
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

## Pubblicazione anticipata del JPEG

- Aggiornare anche Eastwind Downloader. Verificare che il suo endpoint HTTPS
  termini in `/v1/graphql` e che la connessione Hasura esistente consenta
  la lettura delle pratiche tramite `/v1/query`. Il controllo avviene ogni
  15 secondi, con al massimo tre tentativi per fase a distanza di un minuto.
  Con `EASTWIND_REPLACEMENT_SNAPSHOTS=false` rimane il solo cron ordinario.
- La Control API usa 180 secondi per il live. Quando il live è verificato,
  il termine complessivo per un JPEG pubblico è di 420 secondi dalla commutazione
  (`WEBCAM_REPLACEMENT_SNAPSHOT_TIMEOUT_SECONDS`), mai inferiore al termine live.
  Ricaricare le schede di Facile aperte prima del rilascio. Il ripristino
  manuale richiede la data di avvio del tentativo per evitare azioni obsolete.

## Verifica del fotogramma e scelta dell’operatore

- Con la pubblicazione abilitata verificare sia ONVIF sia il JPEG ottenuto
  dal comando HTTP di Eastwind. Il confronto della maschera usa il secondo.
  La verifica viene ripetuta prima di cambiare sorgente. Un rifiuto HTTP
  o un’immagine non valida blocca il passaggio senza cambiare la webcam.
- Se alla scadenza manca solo il fotogramma e un segmento HLS è stato
  decodificato negli ultimi 45 secondi, il servizio mantiene la sorgente.
  La pratica resta in attesa anche chiudendo Facile. L’operatore può
  riavviare la verifica o confermare il ripristino. Nessun aggiornamento
  dell’inventario prima della conferma effettiva di entrambi i servizi.
- L’API espone snapshot_decision per le righe media con questo dettaglio.
  Non tornare alla versione precedente con pratiche in attesa di decisione.
  Fare prima risolvere la scelta all’operatore. Nessuna nuova migrazione
  dopo webcam-replacement-reopen.sql. La riapertura conserva la prova
  in laboratorio e scarta le precedenti conferme sul posto. L’annullamento
  successivo a una sostituzione già completata segue il flusso storico,
  poiché al completamento vengono eliminati i dati temporanei.
