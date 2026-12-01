# secure-link

Condivisione di password tramite link a utilizzi limitati, con cifratura lato client (AES-256-GCM).

## Avvio (con Nginx Proxy Manager)
    cp .env.example .env     # impostare CREATE_TOKEN, PORT e TRUST_PROXY (IP/CIDR del proxy)
    docker compose up -d --build

In Nginx Proxy Manager, Proxy Host:
- Forward Hostname: `<IP-macchina-docker>` - Port: `<PORT>` (default `3000`) - Scheme: `http`
- Block Common Exploits: attivo; Websockets: non necessari
- SSL: certificato Let's Encrypt, Force SSL, HTTP/2, HSTS attivi
- Scheda Advanced: `client_max_body_size 32k;`

Non usare Access List con autenticazione sull'intero host: bloccherebbe i destinatari.
La protezione della creazione è affidata a `CREATE_TOKEN`.
Variabili opzionali: `MAX_VIEWS` (20), `MAX_TTL` (604800 s).

## Manutenzione dipendenze
- Il `package-lock.json` è incluso e va versionato: il build usa `npm ci`, che installa esattamente quelle versioni.
- Controllo periodico: `npm audit --omit=dev` e `npm outdated`.
- Aggiornamento: `npm update`, prova funzionale, poi commit del nuovo lockfile e `docker compose up -d --build`.

## Modello di sicurezza
- La chiave è nel fragment dell'URL (`#...`) e non raggiunge mai il server né i suoi log.
- Il server salva solo testo cifrato in Redis, senza persistenza su disco, con TTL.
- Il contatore utilizzi è decrementato in modo atomico (script Lua); all'ultimo utilizzo il record è eliminato.
- L'apertura del link mostra solo una pagina di conferma: l'utilizzo viene consumato dal POST esplicito, quindi anteprime e scanner non lo consumano.
- Con passphrase, la chiave AES è derivata via PBKDF2 (600.000 iterazioni) da chiave del link e passphrase.

## Limiti noti
- Chi controlla il server controlla il JavaScript servito: curare l'hardening del deploy.
- Una passphrase errata consuma un utilizzo.
- Backup della VM o snapshot di Redis possono conservare segreti: non includere Redis nei backup.
