# Mini Scanner Web (Ruby)

Un mini scanner de vulnérabilités web (XSS réfléchie, injection SQL, redirection ouverte, en-têtes de sécurité, cookies) avec une intégration optionnelle à l'API RPC de Metasploit pour lancer des modules `auxiliary` (scanners de détection).

## ⚠️ Avertissement

N'utilise ce scanner que sur des cibles que tu es autorisé à tester : tes propres applications, ou des environnements d'entraînement (DVWA, OWASP Juice Shop, Hack The Box...). Sonder un site sans autorisation est illégal dans la plupart des pays.

## Contenu

| Fichier | Rôle |
|---|---|
| `scanner.rb` | Le scanner : crawl, tests XSS/SQLi/redirection, en-têtes et cookies, rapport JSON/HTML |
| `cible_test.rb` | Mini application volontairement vulnérable, pour s'entraîner en local |
| `msf_integration.rb` | Client RPC Metasploit (msfrpcd), modules `auxiliary` uniquement |

## Utilisation

```bash
ruby cible_test.rb &
ruby scanner.rb http://127.0.0.1:4567 --post --html rapport.html
```

Options principales : `--max`, `--delai`, `--cookie`, `--post`, `--json`, `--html`, `--autorise` (obligatoire pour une cible distante).

## Intégration Metasploit (optionnelle)

```bash
msfrpcd -U msf -P un_mot_de_passe -a 127.0.0.1 -p 55553 -S
ruby msf_integration.rb --nossl --user msf --pass un_mot_de_passe \
  --run scanner/http/http_version --set RHOSTS=127.0.0.1 --set RPORT=80
```

## Architecture

### Trust zones

```mermaid
flowchart LR
  U((Toi)) -->|URL, options, identifiants optionnels| CLI
  subgraph trusted["Zone de confiance : ta machine, pendant l'exécution"]
    CLI["CLI (scanner.rb / msf_integration.rb)"] --> CORE["Cœur (classe Scanner)<br/>crawl, tests d'injection,<br/>génération de rapport"]
    OS["Système d'exploitation<br/>sockets, horloge, aléa"] --> CORE
  end
  subgraph untrusted["Zone non fiable : hors du programme"]
    CIBLE[/"Application web ciblée<br/>réponses NON fiables : peuvent<br/>contenir le payload réfléchi"/]
    MSF[/"msfrpcd (Metasploit)<br/>service distinct, identifiants transmis<br/>en clair si --nossl"/]
    RAPPORT[/"rapport JSON/HTML<br/>texte en clair, lisible par tout programme"/]
  end
  CORE -->|requêtes HTTP avec charges de test| CIBLE
  CIBLE -->|réponses : traitées comme des données,<br/>jamais exécutées ni évaluées| CORE
  CORE -->|uniquement modules auxiliary,<br/>jamais exploit| MSF
  CORE -->|contenu échappé en HTML<br/>avant écriture| RAPPORT
```

Deux points de conception à retenir :
- les réponses de la cible sont toujours traitées comme du texte (`scan`/regex), jamais évaluées : une page piégée ne peut pas faire exécuter du code au scanner ;
- le rapport HTML échappe lui-même son contenu (`CGI.escapeHTML`), pour éviter qu'une XSS détectée sur la cible ne se rejoue dans le rapport une fois ouvert dans un navigateur.

## Licence

MIT, voir `LICENSE`.
