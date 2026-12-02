# Guida rapida a prova di neofita — `pwnscan`

`pwnscan` analizza un binario CTF **senza eseguirlo mai** e ti dice: quali protezioni ha, dove sono i punti deboli, e come arrivarci. Questa guida ti porta dal nulla al primo report in pochi minuti.

---

## 0. Cosa ti serve prima di iniziare

| Requisito | Come verificarlo |
|---|---|
| Python 3.9 o superiore | scrivi `python --version` nel terminale |
| Il binario da analizzare (ELF, PE o Mach-O) | es. `./challenge` |
| Ghidra (opzionale, solo per analisi approfondita) | vedi il [Passo 4](#4-analisi-approfondita-con-ghidra-opzionale) |

> Su Windows apri **Git Bash** o **PowerShell** dentro la cartella del progetto. Tutti i comandi qui sotto sono già pronti da copiare.

---

## 1. Installa pwnscan (una volta sola)

Dalla cartella `pwnscan/` (quella che contiene `pyproject.toml`):

```console
python -m pip install .
```

Se il comando `pwnscan` viene riconosciuto, sei a posto. In alternativa, **senza installare nulla**:

```console
set PYTHONPATH=src        # Windows CMD/PowerShell (adatta se usi Git Bash: export PYTHONPATH=src)
python -m pwnscan --version
```

---

## 2. Primo report in 30 secondi

```console
pwnscan ./challenge
```

Se non hai installato il pacchetto, usa invece:

```console
python -m pwnscan ./challenge
```

### Cosa leggi nell'output

```text
pwnscan ELF 64-bit x86_64
target: ./challenge
sha256: 92c44c48...
entrypoint: 0x1200
mitigations: aslr=on, nx=on, pie=on, relro=on, stack_canary=on, fortify=off
imports: printf, read, ...
findings: 4 (1 high, 2 medium, 1 info)

------------------------------------------------------------
[HIGH] PWN-FMT-001 Attacker-reachable dynamic format candidate
  confidence: high
  exploit:    validation-only
  flag path:  Manual confirmation required ...
  evidence:   dynamic format argument at 00101875 in func -> printf
  vector:     Send `%p.%p.%p` to confirm pointer disclosure. ...
  validate:   Compare output for a literal marker and `%p.%p.%p`.
  patch:      Pass a constant format such as `%s` ...
```

| Riga | Significato |
|---|---|
| `pwnscan ELF 64-bit ...` | tipo di file e architettura rilevati |
| `mitigations: ...` | protezioni attive (`on`) / disattive (`off`) / ignote (`unknown`) |
| `findings: 4 (1 high, ...)` | **riepilogo**: quanti problemi e di che gravità |
| `[HIGH] PWN-FMT-001 ...` | un finding: gravità, codice, titolo (colore = gravità) |
| `confidence:` | quanto è sicuro lo scanner (high/medium/low) |
| `evidence:` | prove concrete trovate nel binario |
| `vector:` | come un attaccante potrebbe sfruttare il problema |
| `validate:` | passi per confermare a mano (nel debugger / runner CTF) |
| `patch:` | come sistemarlo lato difesa |

I colori sono automatici sul terminale: **rosso** = critical/high, **giallo** = medium, **ciano** = low, **grigio** = info.

---

## 3. I 5 comandi che userai sempre

```console
pwnscan ./challenge                                  # report testuale a schermo
pwnscan ./challenge --format json --pretty           # report JSON leggibile (per script)
pwnscan ./challenge -o report.txt                    # salva il report su file (senza colori)
pwnscan ./challenge --min-severity high              # mostra solo high/critical
pwnscan ./challenge --fail-on high                   # exit code 3 se trova high/critical (CI)
pwnscan ./cartella_challenge/ --min-severity medium  # triage batch di più binari insieme
```

Passando una cartella, `pwnscan` scansiona tutti i binari supportati al suo interno, abbina automaticamente eventuali `<nome>.ghidra.json` presenti accanto ai binari e stampa una tabella riassuntiva (oppure un array JSON con `--format json`). Tutte le opzioni complete: `pwnscan --help`

---

## 4. Analisi approfondita con Ghidra (opzionale)

Senza Ghidra ottieni già metadati e finding di base. Con Ghidra ottieni anche offset sullo stack, format string dinamiche, UAF e catene ret2win complete.

### Metodo A — automatico (consigliato se hai Ghidra installato)

```console
pwnscan ./challenge --ghidra-auto --ghidra-cache --ghidra-home C:\Tools\ghidra_12.0_PUBLIC
```

Con `--ghidra-cache`, `pwnscan` salva `<target>.ghidra.json` e lo riusa automaticamente nelle esecuzioni successive finché il binario non cambia (verifica SHA-256). Sul terminale vedi il progresso (`running Ghidra headless analysis...`). Puoi anche impostare la variabile d'ambiente `GHIDRA_HOME` ed evitare `--ghidra-home`. Timeout regolabile con `--ghidra-timeout 600` (secondi, default 300).

### Metodo B — manuale (da Ghidra Desktop)

1. Apri il binario in Ghidra e aspetta che finisca l'analisi.
2. Esegui lo script: menu **Script Manager → PwnscanExport.java** (tasto destro → Run).
3. Salva il JSON esportato e passalo a pwnscan:

```console
pwnscan ./challenge --ghidra ./challenge.ghidra.json
```

> `--ghidra` e `--ghidra-auto` sono **mutuamente esclusivi**: usane uno solo.

---

## 5. Salvare e confrontare i report

```console
pwnscan ./challenge -o report.txt
pwnscan ./challenge --format json --pretty -o report.json
```

Il file salvato con `-o` **non contiene codici colore**, ed è ideale per `git diff` o allegati.

---

## 6. Codici di uscita

| Codice | Significato |
|---|---|
| `0` | scansione ok |
| `2` | errore: file mancante, formato non supportato, opzioni sbagliate, errore Ghidra |
| `3` | trovati finding ≥ soglia `--fail-on` (utile in CI) |

---

## 7. FAQ — se qualcosa non va

| Sintomo | Causa | Soluzione |
|---|---|---|
| `pwnscan: target is not a file: ...` | percorso sbagliato | controlla il path del binario (`ls ./challenge`) |
| `python: command not found` / `python3` | Python non nel PATH | prova `python3` al posto di `python`, o reinstalla Python con "Add to PATH" |
| `ModuleNotFoundError: pwnscan` | non installato e PYTHONPATH mancante | `set PYTHONPATH=src` puis `python -m pwnscan ...` |
| i colori "sporcano" l'output in un file | hai usato `--color always` con `-o` | rimuovi `--color always`, oppure usa `--color never` |
| non vedo i colori sul terminale | output non è un TTY o `NO_COLOR` è impostato | usa `--color always`, oppure togli `NO_COLOR` |
| `choose either --ghidra or --ghidra-auto` | passati entrambi | usane uno solo |
| `--ghidra-timeout must be positive` | timeout 0 o negativo | usa un numero ≥ 1, es. `--ghidra-timeout 300` |
| `invalid Ghidra export schema` | il JSON non è un export di PwnscanExport | riesegui lo script dentro Ghidra e usa il file prodotto |
| il report non mostra offset/indirizzi di stringhe | manca l'export Ghidra | aggiungi `--ghidra file.ghidra.json` (vedi Passo 4); in Ghidra usa **Window → Defined Strings** e i cross-reference |

---

## 8. Nota di sicurezza

`pwnscan` **non esegue mai il binario**: lo legge solo come byte. I payload e gli indirizzi che appaiono nel report sono ipotesi statiche: validali sempre in un ambiente CTF autorizzato (runner della challenge, VM isolata) prima di usarli davvero.
