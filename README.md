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
  custodite nel registro privato soltanto a partire dall'attivazione.
- `complete` richiede la prova `live` di streaming e snapshot sull'originale
  e poi rimuove l'istanza privata e le sue prove. Conserva l'esito finale e il
  registro per `rollback`. `discard_test` libera una bozza annullata o la
  preparazione rimasta dopo un ripristino. Le verifiche rispettano le
  pianificazioni attive. Quando lo snapshot pubblico è disabilitato, la prova
  usa uno snapshot privato della webcam originale.

I comandi sono funzioni SQL invoker e la migrazione revoca l'accesso a
`PUBLIC`. L'integrazione successiva deve esporli solo tramite il backend
amministrativo con identità nominativa e assegnare i permessi al ruolo scelto.
Gli esiti delle sonde, la conferma in sito e la risoluzione dei segreti sono
responsabilità di quel backend. La migrazione attuale rimuove soltanto risorse
nel registro privato. Il backend dovrà verificare e chiudere eventuali stream
di anteprima, prenotazioni d'inventario e altre risorse esterne create
esclusivamente per il collaudo prima di invocare `complete`.

Il test usa uno schema sintetico. Eseguirlo con `psql -X -d <db-di-test-vuoto> -f test/webcam-replacement.sql`
su un database locale usa e getta. Il test copre le tre topologie, l'isolamento,
il trasferimento, il ripristino e la pulizia dopo esito positivo.
