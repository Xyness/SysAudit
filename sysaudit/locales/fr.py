"""French.

Keyed by the English text as it is written in the source. The keys are checked
against the source by the test suite, so a reworded finding fails the build
rather than quietly reverting to English.

A {} in a key is a value the check filled in. The French must have the same
number of them, in the order the English put them, because the values are
carried across positionally.
"""

NAME = "Français"

# -- the interface ---------------------------------------------------------

INTERFACE = {
    # terminal chrome
    "machine security audit": "audit de sécurité de la machine",
    "developed by": "développé par",
    "auditing": "audit de",
    "machine": "machine",
    "system": "système",
    "score": "score",
    "findings": "constats",
    "finding": "constat",
    "accepted": "acceptés",
    "run": "exécution",
    "report": "rapport",
    "module": "module",
    "status": "état",
    "time": "durée",
    "note": "note",
    "needs": "requiert",
    "what it looks at": "ce qu'il regarde",
    "need": "requièrent",
    "administrator": "administrateur",
    "root": "root",
    "network": "réseau",
    "started": "démarré",
    "in": "en",
    "done in": "terminé en",
    "ok": "ok",
    "failed": "échec",
    "nothing found": "rien trouvé",
    "nothing to fix": "rien à corriger",
    "no reason given": "aucune raison donnée",
    "accepted until": "accepté jusqu'au",
    "fix": "correctif",
    "info": "info",

    # severities, as the tally prints them and as the table uppercases them.
    # The plural forms exist because a French adjective agrees in number and an
    # English one does not; plural() falls back to the singular where the
    # language has no plural to look up.
    "critical": "critique",
    "high": "élevé",
    "medium": "moyen",
    "low": "faible",
    "criticals": "critiques",
    "highs": "élevés",
    "mediums": "moyens",
    "lows": "faibles",
    "infos": "infos",

    # score bands
    "LOW RISK": "RISQUE FAIBLE",
    "MEDIUM RISK": "RISQUE MOYEN",
    "HIGH RISK": "RISQUE ÉLEVÉ",
    "CRITICAL RISK": "RISQUE CRITIQUE",

    # preamble and config line
    "config:": "config :",
    "profile": "profil",
    "acceptance": "acceptation",
    "acceptances": "acceptations",
    "relevelled": "requalifiés",
    "ignored path": "chemin ignoré",
    "ignored paths": "chemins ignorés",
    "this platform is not one of the three that are audited: almost every check has nothing to "
    "look at, and the score will not mean anything":
        "cette plateforme n'est pas l'une des trois qui sont auditées : presque aucun contrôle "
        "n'a de quoi regarder, et le score ne voudra rien dire",
    "running without {}: the checks that need it are skipped, and they say so rather than passing":
        "exécution sans {} : les contrôles qui en ont besoin sont sautés, et ils le disent au "
        "lieu de passer",
    "{} not counted, listed below with the reason":
        "{} non comptés, listés plus bas avec leur raison",

    # the module catalogue
    "cve runs with the rest unless you pass --no-cve, and it is most of the runtime":
        "cve tourne avec les autres sauf si vous passez --no-cve, et c'est l'essentiel du temps "
        "d'exécution",
    "most checks": "la plupart des contrôles",
    "some checks": "certains contrôles",
    "OS and kernel, services, what starts on its own, escalation paths, patch level":
        "OS et noyau, services, ce qui démarre tout seul, chemins d'élévation, niveau de correctifs",
    "listening sockets, firewall state, live connections, interfaces":
        "sockets en écoute, état du pare-feu, connexions actives, interfaces",
    "accounts, SSH keys and the sshd config, sudo rules, logins, password policy":
        "comptes, clés SSH et config sshd, règles sudo, connexions, politique de mot de passe",
    "permissions, world-writable paths, recent changes, shell history":
        "permissions, chemins inscriptibles par tous, modifications récentes, historique du shell",
    "kernel settings, mandatory access control, secure boot, platform protections":
        "réglages noyau, contrôle d'accès obligatoire, secure boot, protections de la plateforme",
    "private keys, cloud credentials, tokens in dotfiles and in history":
        "clés privées, identifiants cloud, jetons dans les dotfiles et dans l'historique",
    "installed packages matched against OSV.dev":
        "paquets installés confrontés à OSV.dev",

    # the gate
    "gate failed": "seuil non tenu",
    "the report is still at": "le rapport est toujours dans",
    "{} finding(s) at {} or worse": "{} constat(s) au niveau {} ou pire",
    "score {} is below the {} required": "le score {} est en dessous des {} exigés",
    "module(s) did not finish, so the score is optimistic: {}":
        "des modules ne sont pas allés au bout, le score est donc optimiste : {}",
    "{} new finding(s) at {} or worse since the last audit":
        "{} nouveau(x) constat(s) au niveau {} ou pire depuis le dernier audit",
    "unknown module:": "module inconnu :",
    "unknown language:": "langue inconnue :",
    "nothing to accept: that report has no findings that count":
        "rien à accepter : ce rapport n'a aucun constat qui compte",
    "--no-config cannot be combined with --config or --baseline":
        "--no-config ne peut pas être combiné avec --config ni --baseline",

    # Errors from a file the reader wrote. The paths and the parser's own text
    # travel through as they are; only the sentence around them is translated.
    "{}: cannot be read ({})": "{} : lecture impossible ({})",
    "{}: not UTF-8 ({})": "{} : n'est pas de l'UTF-8 ({})",
    "{}: not valid TOML ({})": "{} : n'est pas du TOML valide ({})",
    "{}: not JSON ({})": "{} : n'est pas du JSON ({})",
    "{}: not a sysaudit report. Write one with: sysaudit run -f json -o {}":
        "{} : ce n'est pas un rapport sysaudit. Écrivez-en un avec : sysaudit run -f json -o {}",
    "{}: reading a config file needs tomllib, which Python 3.10 does not have. Install it with: "
    "pip install tomli":
        "{} : lire un fichier de configuration demande tomllib, que Python 3.10 n'a pas. "
        "Installez-le avec : pip install tomli",
    "{}: [[accepted]] entry {} is not a table":
        "{} : l'entrée [[accepted]] n° {} n'est pas une table",
    "{}: [[accepted]] entry {} has no id":
        "{} : l'entrée [[accepted]] n° {} n'a pas d'id",
    "unknown profile: {}. available: {}": "profil inconnu : {}. disponibles : {}",
    "network.expected_ports must be a list of port numbers":
        "network.expected_ports doit être une liste de numéros de port",
    "files.ignore_paths must be a list of paths or globs":
        "files.ignore_paths doit être une liste de chemins ou de motifs",
    "severity.{}: {} is not one of {}": "severity.{} : {} n'est pas l'un de {}",
    "expires: {} is not a YYYY-MM-DD date or 'never'":
        "expires : {} n'est pas une date AAAA-MM-JJ ni « never »",
    "{}.{} must be a count, not {}": "{}.{} doit être un nombre, pas {}",
    "unknown severity:": "gravité inconnue :",
    "available:": "disponibles :",

    # sysaudit baseline
    "wrote": "écrit",
    "entries": "entrées",
    "every reason in it is empty, and an entry you cannot write a reason for is an entry that "
    "should not be there. Point a run at it with --baseline.":
        "chaque raison y est vide, et une entrée dont vous ne pouvez pas écrire la raison est une "
        "entrée qui n'a rien à y faire. Pointez une exécution dessus avec --baseline.",
    "{} of these are high or critical. Accepting one of those is a decision to live with it, not "
    "a way to make the report quieter.":
        "{} d'entre elles sont élevées ou critiques. En accepter une, c'est décider de vivre "
        "avec, pas un moyen de rendre le rapport plus silencieux.",

    # sysaudit explain
    "thing it can say": "chose qu'il peut dire",
    "things it can say": "choses qu'il peut dire",
    "see also:": "voir aussi :",
    "no such finding:": "constat inconnu :",
    "there are {} of them, from {} to {}": "il y en a {}, de {} à {}",
    "or": "ou",
    "depending on what it finds": "selon ce qu'il trouve",

    # sysaudit fix
    "Remediation notes for {machine}, written from a SysAudit report of {date}.":
        "Notes de remédiation pour {machine}, écrites depuis un rapport SysAudit du {date}.",
    "NOTHING IN THIS FILE RUNS. Every command below is commented out, and it is commented out "
    "for a reason rather than as a formality: this tool does not know which command under a "
    "finding tells you something and which one restarts the ssh daemon you are connected over. "
    "Some of them have a placeholder that has to be filled in first.":
        "RIEN DANS CE FICHIER NE S'EXÉCUTE. Chaque commande ci-dessous est commentée, et elle "
        "l'est pour une raison et non par formalité : cet outil ne sait pas laquelle des "
        "commandes d'un constat vous apprend quelque chose et laquelle redémarre le démon ssh par "
        "lequel vous êtes connecté. Certaines portent un paramètre à remplir d'abord.",
    "Read a block, decide, uncomment what you want, and run it yourself. Deciding is the work; "
    "what this file saves you is the typing.":
        "Lisez un bloc, décidez, décommentez ce que vous voulez, et lancez-le vous-même. Décider "
        "est le travail ; ce que ce fichier vous épargne, c'est la frappe.",
    "{count} finding(s), worst first. Accepted findings are not here.":
        "{count} constat(s), du pire au moindre. Les constats acceptés n'y sont pas.",
    "There is nothing to run for this one. Read the steps above.":
        "Il n'y a rien à exécuter pour celui-ci. Lisez les étapes ci-dessus.",
    "nothing to write a script for: that report has no findings that anything can be run against":
        "rien pour quoi écrire un script : ce rapport n'a aucun constat contre lequel exécuter "
        "quoi que ce soit",
    "Every command in it is commented out, and it stays that way until you read the block it is "
    "in and uncomment what you want. Nothing was run and nothing on this machine changed.":
        "Chaque commande y est commentée, et elle le reste jusqu'à ce que vous lisiez le bloc où "
        "elle se trouve et décommentiez ce que vous voulez. Rien n'a été exécuté et rien n'a "
        "changé sur cette machine.",

    # sysaudit merge
    "machines": "machines",
    "average": "moyenne",
    "lowest": "plus bas",
    "across": "au total",
    "audited": "audité",
    "did not finish:": "n'est pas allé au bout :",
    "days behind the newest": "jours de retard sur le plus récent",
    "no readable reports were given": "aucun rapport lisible n'a été fourni",
    "the same machine was reported more than once, and only the newest report of each was "
    "counted:":
        "la même machine a été rapportée plusieurs fois, et seul le rapport le plus récent de "
        "chacune a été compté :",
    "on more than one machine, which is where fixing it once is worth the most:":
        "présent sur plus d'une machine, là où corriger une fois vaut le plus :",
    "a module that stopped early reported none of what it looks at, so those scores are "
    "optimistic by exactly those checks":
        "un module qui s'est arrêté en route n'a rapporté rien de ce qu'il regarde : ces scores "
        "sont optimistes d'exactement ces contrôles",
    "{} machine(s) have a finding at {} or worse":
        "{} machine(s) portent un constat au niveau {} ou pire",
    "Fleet audit": "Audit de parc",
    "Fleet audit report": "Rapport d'audit de parc",
    "Machines": "Machines",
    "Average score": "Score moyen",
    "On more than one machine": "Présent sur plus d'une machine",
    "These are the findings that are not about one machine. Each one is a decision that was made "
    "the same way everywhere, which is what makes it worth fixing once at the source rather than "
    "once per host.":
        "Voici les constats qui ne portent pas sur une seule machine. Chacun est une décision "
        "prise de la même façon partout, et c'est ce qui rend utile de la corriger une fois à la "
        "source plutôt qu'une fois par machine.",
    "A module that stopped early reported none of what it looks at, so that machine's score is "
    "optimistic by exactly those checks. A report much older than the others describes a machine "
    "as it was.":
        "Un module qui s'est arrêté en route n'a rapporté rien de ce qu'il regarde : le score de "
        "cette machine est optimiste d'exactement ces contrôles. Un rapport bien plus ancien que "
        "les autres décrit une machine telle qu'elle était.",

    # sysaudit diff
    "before": "avant",
    "after": "après",
    "from": "depuis",
    "moved": "bougé",
    "fixed": "corrigé",
    "fixeds": "corrigés",
    "new": "nouveau",
    "news": "nouveaux",
    "changed": "modifié",
    "changeds": "modifiés",
    "unchanged": "inchangé",
    "unchangeds": "inchangés",
    "entry": "entrée",
    "nothing moved": "rien n'a bougé",
    "delta": "écart",
    "was": "était",
    "now": "est",
    "not compared:": "non comparés :",
    "these two reports are about different machines, so what looks fixed below was never on the "
    "same host as what replaced it":
        "ces deux rapports portent sur des machines différentes : ce qui semble corrigé plus bas "
        "n'a jamais été sur la même machine que ce qui l'a remplacé",
    "A module that only ran on one side, or crashed on one side, reports nothing rather than "
    "nothing to report, and its findings would look fixed":
        "Un module qui n'a tourné que d'un côté, ou qui a planté d'un côté, ne rapporte rien au "
        "lieu de n'avoir rien à rapporter, et ses constats passeraient pour corrigés",

    # the HTML report
    "Security audit": "Audit de sécurité",
    "Security audit report": "Rapport d'audit de sécurité",
    "Machine": "Machine",
    "System": "Système",
    "Audited": "Audité le",
    "Took": "Durée",
    "seconds": "secondes",
    "Summary": "Synthèse",
    "Severity": "Gravité",
    "Found": "Trouvés",
    "What it means": "Ce que cela veut dire",
    "Score by module": "Score par module",
    "Findings": "Constats",
    "How to fix": "Comment corriger",
    "What the check found": "Ce que le contrôle a trouvé",
    "Accepted": "Acceptés",
    "Generated by": "Généré par",
    "and": "et",
    "finding needs": "constat demande",
    "findings need": "constats demandent",
    "Every module starts at 100 and loses points per finding, capped per severity so that one "
    "talkative check cannot sink the score on its own. A finding that could not run says so "
    "rather than counting as a pass.":
        "Chaque module part de 100 et perd des points par constat, avec un plafond par gravité "
        "pour qu'un seul contrôle bavard ne puisse pas couler le score à lui seul. Un contrôle "
        "qui n'a pas pu s'exécuter le dit au lieu de compter comme réussi.",
    "An audit reports what it was able to look at. Checks that needed privileges it did not have "
    "are listed as informational rather than silently passed.":
        "Un audit rapporte ce qu'il a pu regarder. Les contrôles qui demandaient des privilèges "
        "dont il ne disposait pas sont listés comme informatifs plutôt que passés en silence.",
    "Nothing found on this machine needs attention. What follows is context: inventories, and "
    "the checks that could not run.":
        "Rien de ce qui a été trouvé sur cette machine ne demande d'attention. Ce qui suit est "
        "du contexte : des inventaires, et les contrôles qui n'ont pas pu s'exécuter.",
    "{count} {verb} attention: {listed}. They are listed worst first, and each one carries the "
    "steps that fix it.":
        "{count} {verb} de l'attention : {listed}. Ils sont listés du pire au moindre, et chacun "
        "porte les étapes qui le corrigent.",
    "{count} finding(s) on this machine are accepted by a config file. They are true, and they "
    "do not count towards the score above. Each one carries the reason it was accepted and the "
    "date the acceptance runs out, after which it comes back on its own.":
        "{count} constat(s) sur cette machine sont acceptés par un fichier de configuration. Ils "
        "sont exacts, et ils ne comptent pas dans le score ci-dessus. Chacun porte la raison pour "
        "laquelle il a été accepté et la date d'expiration de cette acceptation, après quoi il "
        "revient de lui-même.",
    "No reason was given. An acceptance nobody wrote a reason for is one nobody will be able to "
    "defend, including whoever wrote it.":
        "Aucune raison n'a été donnée. Une acceptation dont personne n'a écrit la raison est une "
        "acceptation que personne ne saura défendre, y compris celui qui l'a écrite.",

    # severity guide
    "Critical": "Critique",
    "Fix now. As described, this hands the machine to whoever finds it.":
        "À corriger maintenant. Tel quel, cela livre la machine à qui la trouve.",
    "High": "Élevé",
    "Fix this week. It exposes the machine or removes a barrier that should be there.":
        "À corriger cette semaine. Cela expose la machine ou supprime une barrière qui devrait "
        "être là.",
    "Medium": "Moyen",
    "Worth fixing. It makes an attack easier rather than possible on its own.":
        "Mérite d'être corrigé. Cela facilite une attaque plutôt que de la rendre possible à soi "
        "seul.",
    "Low": "Faible",
    "Tidy up when convenient.": "À ranger quand ce sera commode.",
    "Informational": "Informatif",
    "Nothing to fix. Inventories, context, and the checks that could not run.":
        "Rien à corriger. Inventaires, contexte, et les contrôles qui n'ont pas pu s'exécuter.",
}


# -- the engine ------------------------------------------------------------

ENGINE = {
    "Unsupported platform": "Plateforme non prise en charge",
    "SysAudit audits Linux, macOS and Windows. On {} almost every check has nothing to look at, "
    "so the score below means nothing.":
        "SysAudit audite Linux, macOS et Windows. Sur {}, presque aucun contrôle n'a de quoi "
        "regarder, donc le score ci-dessous ne veut rien dire.",
    "Read this report as unknown rather than as good news.":
        "Lisez ce rapport comme une inconnue, pas comme une bonne nouvelle.",
    "The checks are written for Linux, macOS and Windows. On anything else they find nothing, "
    "which is not the same as there being nothing to find.":
        "Les contrôles sont écrits pour Linux, macOS et Windows. Ailleurs ils ne trouvent rien, "
        "ce qui n'est pas la même chose qu'il n'y ait rien à trouver.",

    "Findings accepted by the config file":
        "Constats acceptés par le fichier de configuration",
    "{} finding(s) are accepted and do not count towards the score. {} of them carry no reason. "
    "They are still in this report, below.":
        "{} constat(s) sont acceptés et ne comptent pas dans le score. {} d'entre eux ne portent "
        "aucune raison. Ils sont toujours dans ce rapport, plus bas.",
    "{} finding(s) are accepted and do not count towards the score. They are still in this "
    "report, below.":
        "{} constat(s) sont acceptés et ne comptent pas dans le score. Ils sont toujours dans ce "
        "rapport, plus bas.",
    "Read them anyway. An accepted finding is a decision, and decisions go stale.":
        "Lisez-les quand même. Un constat accepté est une décision, et les décisions se périment.",
    "The score above is the score of everything else. These are excluded from it by a file, not "
    "by anything that happened on the machine.":
        "Le score ci-dessus est le score de tout le reste. Ceux-ci en sont exclus par un fichier, "
        "pas par quoi que ce soit qui se serait passé sur la machine.",
    "Each one carries the reason it was accepted and the date the acceptance runs out. When it "
    "does, the finding comes back on its own and starts counting again.":
        "Chacun porte la raison pour laquelle il a été accepté et la date d'expiration de cette "
        "acceptation. Le jour venu, le constat revient de lui-même et recommence à compter.",
    "A reason that is empty is an acceptance nobody will be able to defend in six months, "
    "including the person who wrote it.":
        "Une raison vide est une acceptation que personne ne saura défendre dans six mois, y "
        "compris celui qui l'a écrite.",

    "Accepted findings whose acceptance has run out":
        "Constats acceptés dont l'acceptation a expiré",
    "{} acceptance(s) have passed their expiry date. Those findings are back in the report and "
    "back in the score.":
        "{} acceptation(s) ont dépassé leur date d'expiration. Ces constats sont de retour dans "
        "le rapport et de retour dans le score.",
    "Decide again: fix it, or write a new date and a reason that is still true.":
        "Décidez à nouveau : corrigez, ou écrivez une nouvelle date et une raison encore vraie.",
    "This is not a new problem on the machine. It is an old decision that was given an end date, "
    "and the date has passed.":
        "Ce n'est pas un nouveau problème sur la machine. C'est une vieille décision à laquelle "
        "on avait donné une échéance, et l'échéance est passée.",
    "If the reason still holds, extend the entry in the config file. If it does not, the finding "
    "is above and it needs fixing.":
        "Si la raison tient toujours, prolongez l'entrée dans le fichier de configuration. Sinon, "
        "le constat est plus haut et il demande à être corrigé.",
    "An acceptance with no expiry never gets here, which is why one is written by default.":
        "Une acceptation sans expiration n'arrive jamais ici, et c'est pour cela qu'une date est "
        "écrite par défaut.",

    "Error in {} module": "Erreur dans le module {}",
    "Module '{}' encountered an error: {}": "Le module « {} » a rencontré une erreur : {}",
    "Check permissions and try running with sudo.":
        "Vérifiez les permissions et réessayez avec sudo.",
    "This module stopped early, so its part of the report is incomplete and the score it "
    "contributed is optimistic.":
        "Ce module s'est arrêté en route : sa partie du rapport est incomplète et le score qu'il "
        "a contribué est optimiste.",
    "Re-run elevated. Most of these are a permission the check did not have.":
        "Relancez avec les privilèges. La plupart de ces erreurs sont une permission qui manquait "
        "au contrôle.",
    "If it happens again with privileges, the error below is worth an issue on the repository.":
        "Si cela se reproduit avec les privilèges, l'erreur ci-dessous mérite une issue sur le "
        "dépôt.",
}


# -- cve -------------------------------------------------------------------

CVE = {
    "CVE matching is not available on Windows":
        "La correspondance CVE n'est pas disponible sur Windows",
    "OSV.dev indexes distribution packages and language ecosystems. It has no ecosystem for "
    "Windows software, so installed programs cannot be matched against it and this module has "
    "nothing to report either way.":
        "OSV.dev indexe les paquets de distribution et les écosystèmes de langages. Il n'a pas "
        "d'écosystème pour les logiciels Windows : les programmes installés ne peuvent pas y être "
        "confrontés, et ce module n'a donc rien à rapporter, ni dans un sens ni dans l'autre.",
    "Keep Windows Update on, and update installed applications through winget or their own "
    "updaters.":
        "Laissez Windows Update actif, et mettez à jour les applications installées via winget ou "
        "leur propre mécanisme de mise à jour.",
    "This is not a clean result, it is an absence of one. Nothing was matched.":
        "Ce n'est pas un résultat propre, c'est l'absence de résultat. Rien n'a été confronté.",
    "Windows Update covers Windows itself; the applications on top of it update separately.":
        "Windows Update couvre Windows lui-même ; les applications posées dessus se mettent à "
        "jour séparément.",

    "Unable to retrieve installed packages":
        "Impossible de récupérer les paquets installés",
    "Could not enumerate installed packages for CVE matching.":
        "L'énumération des paquets installés pour la correspondance CVE a échoué.",
    "Ensure package manager is accessible.":
        "Assurez-vous que le gestionnaire de paquets est accessible.",
    "No package list came back, so no version was compared against anything. Treat this as "
    "unchecked.":
        "Aucune liste de paquets n'est revenue : aucune version n'a été comparée à quoi que ce "
        "soit. Considérez ceci comme non vérifié.",
    "Run the package manager by hand to see whether it answers.":
        "Lancez le gestionnaire de paquets à la main pour voir s'il répond.",

    "No known CVEs found": "Aucune CVE connue trouvée",
    "Checked {} packages against OSV.dev. No known vulnerabilities found.":
        "{} paquets confrontés à OSV.dev. Aucune vulnérabilité connue trouvée.",
    "Continue keeping packages updated.": "Continuez à tenir les paquets à jour.",
    "Every package the package manager listed was checked, not a sample of them, so this covers "
    "the machine rather than part of it.":
        "Tous les paquets listés par le gestionnaire ont été vérifiés, pas un échantillon : ceci "
        "couvre donc la machine et non une partie d'elle.",
    "{} of the {} installed packages were checked. The rest were left out by a ceiling that "
    "exists to bound the runtime, so treat them as unchecked.":
        "{} des {} paquets installés ont été vérifiés. Les autres ont été laissés de côté par un "
        "plafond qui existe pour borner le temps d'exécution : considérez-les comme non vérifiés.",
    "Nothing found is also a function of what OSV knows about your distribution. It is a good "
    "sign, not a guarantee.":
        "Ne rien trouver dépend aussi de ce qu'OSV sait de votre distribution. C'est bon signe, "
        "pas une garantie.",

    "Critical CVEs found in installed packages":
        "CVE critiques trouvées dans les paquets installés",
    "{} critical vulnerability(ies) detected.": "{} vulnérabilité(s) critique(s) détectée(s).",
    "Update affected packages immediately.":
        "Mettez à jour les paquets concernés immédiatement.",
    "Update these first. Critical here means remotely exploitable or trivially exploitable, "
    "usually both.":
        "Commencez par celles-ci. Critique veut dire ici exploitable à distance ou trivialement "
        "exploitable, en général les deux.",
    "Each vulnerability id in the evidence below is a link: osv.dev/vulnerability/<id> gives the "
    "affected ranges and the fixed version.":
        "Chaque identifiant de vulnérabilité dans les éléments ci-dessous est un lien : "
        "osv.dev/vulnerability/<id> donne les versions affectées et la version corrigée.",
    "Restart whatever uses the package. An updated library does nothing for a process that is "
    "still running the old copy, which is why a reboot is the honest end of this.":
        "Redémarrez ce qui utilise le paquet. Une bibliothèque mise à jour ne fait rien pour un "
        "processus qui exécute encore l'ancienne copie, et c'est pour cela qu'un redémarrage est "
        "la fin honnête de l'opération.",
    "If no fixed version exists yet for your distribution, look for whether the vulnerable "
    "feature can be turned off in the meantime.":
        "S'il n'existe pas encore de version corrigée pour votre distribution, cherchez si la "
        "fonctionnalité vulnérable peut être désactivée en attendant.",

    "High severity CVEs found": "CVE de gravité élevée trouvées",
    "{} high severity vulnerability(ies) detected.":
        "{} vulnérabilité(s) de gravité élevée détectée(s).",
    "Update affected packages as soon as possible.":
        "Mettez à jour les paquets concernés dès que possible.",
    "Update these next, once the critical ones are done.":
        "Traitez celles-ci ensuite, une fois les critiques faites.",

    "Medium severity CVEs found": "CVE de gravité moyenne trouvées",
    "{} medium severity vulnerability(ies) detected.":
        "{} vulnérabilité(s) de gravité moyenne détectée(s).",
    "Plan updates for affected packages.":
        "Planifiez la mise à jour des paquets concernés.",
    "These are worth a scheduled update rather than an emergency one.":
        "Celles-ci méritent une mise à jour planifiée plutôt qu'une mise à jour en urgence.",

    "Low severity CVEs found": "CVE de gravité faible trouvées",
    "{} low severity vulnerability(ies) detected.":
        "{} vulnérabilité(s) de gravité faible détectée(s).",
    "Review and update affected packages during next maintenance window.":
        "Revoyez et mettez à jour les paquets concernés lors de la prochaine fenêtre de "
        "maintenance.",
    "Low here often means the vulnerable path is not one you use, so read the advisory before "
    "spending time on it.":
        "Faible veut souvent dire ici que le chemin vulnérable n'est pas celui que vous "
        "empruntez : lisez l'avis avant d'y passer du temps.",

    "Vulnerabilities found that OSV does not rate":
        "Vulnérabilités trouvées qu'OSV ne note pas",
    "{} advisory match(es) carry no severity OSV could give and none this tool could compute "
    "from a CVSS vector. Unrated is not the same as low.":
        "{} correspondance(s) d'avis ne portent aucune gravité qu'OSV ait pu donner, ni aucune "
        "que cet outil ait pu calculer depuis un vecteur CVSS. Non noté n'est pas la même chose "
        "que faible.",
    "Read these advisories yourself. The match is real; only the number is missing.":
        "Lisez ces avis vous-même. La correspondance est réelle ; seul le chiffre manque.",
    "These packages matched a published advisory. What is missing is the rating, not the "
    "vulnerability.":
        "Ces paquets correspondent à un avis publié. Ce qui manque, c'est la note, pas la "
        "vulnérabilité.",
    "The level on this finding is a placeholder for unknown rather than an assessment. One of "
    "these could be trivially remotely exploitable and this tool has no way to tell you so.":
        "Le niveau porté par ce constat tient lieu d'inconnu, ce n'est pas une évaluation. L'une "
        "d'elles pourrait être trivialement exploitable à distance et cet outil n'a aucun moyen "
        "de vous le dire.",
    "Open each id at osv.dev/vulnerability/<id> and read the affected ranges. That page carries "
    "the advisory text even when it carries no score.":
        "Ouvrez chaque identifiant sur osv.dev/vulnerability/<id> et lisez les versions "
        "affectées. Cette page porte le texte de l'avis même quand elle ne porte pas de score.",
    "Most of these are advisories scored with CVSS v4, which is computed from a lookup table "
    "rather than a formula and is not something this tool guesses at.":
        "La plupart sont des avis notés en CVSS v4, qui se calcule à partir d'une table de "
        "correspondance plutôt que d'une formule, et que cet outil ne cherche pas à deviner.",
}


# -- hardening -------------------------------------------------------------

HARDENING = {
    "Address space layout randomisation is not fully on":
        "La randomisation de l'espace d'adressage n'est pas pleinement active",
    "{} is {} rather than 2. Programs on this machine are loaded at addresses an attacker can "
    "predict, which is the assumption most memory-corruption exploits are written against.":
        "{} vaut {} au lieu de 2. Les programmes de cette machine sont chargés à des adresses "
        "qu'un attaquant peut prévoir, ce qui est justement l'hypothèse sur laquelle la plupart "
        "des exploits de corruption mémoire sont écrits.",
    "Set it back to 2 and find out what set it to something else.":
        "Remettez-la à 2, puis trouvez ce qui l'avait mise ailleurs.",
    "Every Linux distribution ships this at 2. A machine where it is not at 2 was changed by "
    "somebody, and the reason is usually a debugger, a profiler, or a benchmark from years ago.":
        "Toutes les distributions Linux la livrent à 2. Une machine où elle n'est pas à 2 a été "
        "modifiée par quelqu'un, et la raison est en général un débogueur, un profileur, ou un "
        "banc d'essai d'il y a des années.",
    "Turning it off does not make anything vulnerable on its own. What it does is turn a class "
    "of bug that usually ends in a crash into one that ends in a shell.":
        "La désactiver ne rend rien vulnérable à soi seul. Ce qu'elle fait, c'est transformer une "
        "classe de bogues qui finit d'habitude en plantage en une classe qui finit en shell.",
    "Set it now with sysctl -w, then find the file under /etc/sysctl.d that sets it, or it comes "
    "back at the next boot.":
        "Réglez-la maintenant avec sysctl -w, puis trouvez le fichier sous /etc/sysctl.d qui la "
        "définit, sinon elle revient au prochain démarrage.",

    "Kernel hardening settings that are switched off":
        "Réglages de durcissement du noyau désactivés",
    "{} kernel setting(s) are not at the value that limits what a program on this machine can "
    "reach. None of them is a way in; each is something that stops being in the way once "
    "something else has gone wrong.":
        "{} réglage(s) du noyau ne sont pas à la valeur qui limite ce qu'un programme de cette "
        "machine peut atteindre. Aucun n'est un moyen d'entrer ; chacun est quelque chose qui "
        "cesse de faire obstacle une fois qu'autre chose a mal tourné.",
    "Read what each one gives away below, then set the ones that apply to this machine.":
        "Lisez plus bas ce que chacun concède, puis réglez ceux qui s'appliquent à cette machine.",
    "Every entry below names the setting, what it is, and what leaving it there gives away. Read "
    "that column rather than setting all of them.":
        "Chaque entrée ci-dessous nomme le réglage, sa valeur, et ce que le laisser ainsi "
        "concède. Lisez cette colonne plutôt que de tous les régler.",
    "Several of these are the upstream kernel default rather than something that was turned off: "
    "distributions differ on which ones they harden. That does not make the consequence "
    "different, it makes it nobody's decision yet.":
        "Plusieurs d'entre eux sont la valeur par défaut du noyau amont plutôt que quelque chose "
        "qui aurait été désactivé : les distributions ne durcissent pas les mêmes. Cela ne change "
        "pas la conséquence, cela veut dire que personne n'a encore décidé.",
    "sysctl -w changes it now, and a file under /etc/sysctl.d makes it survive a reboot. Doing "
    "only the first is the common way this gets undone.":
        "sysctl -w le change maintenant, et un fichier sous /etc/sysctl.d le fait survivre à un "
        "redémarrage. Ne faire que le premier est la façon habituelle dont cela se défait.",

    "Nothing confines a service that gets broken into":
        "Rien ne confine un service dans lequel on entre",
    "Turn on whichever one your distribution ships and leave it enforcing.":
        "Activez celui que livre votre distribution et laissez-le en mode strict.",
    'Unix permissions answer "who is this process running as". A mandatory access control '
    'framework answers "and what is that particular program allowed to do", which is the '
    'question that matters once a program is doing something it was not written to do.':
        "Les permissions Unix répondent à « sous quelle identité tourne ce processus ». Un cadre "
        "de contrôle d'accès obligatoire répond à « et ce programme-là, qu'a-t-il le droit de "
        "faire », qui est la question qui compte dès qu'un programme fait quelque chose pour quoi "
        "il n'a pas été écrit.",
    "Debian and Ubuntu ship AppArmor, and RHEL, Fedora and their derivatives ship SELinux. Use "
    "the one your distribution ships; the other is a project rather than a setting.":
        "Debian et Ubuntu livrent AppArmor, RHEL, Fedora et leurs dérivées livrent SELinux. "
        "Utilisez celui que livre votre distribution ; l'autre est un projet, pas un réglage.",
    "Permissive mode logs what enforcing mode would have blocked. It is the right way to get "
    "there and the wrong place to stop: a machine left permissive is one where somebody meant to "
    "come back.":
        "Le mode permissif journalise ce que le mode strict aurait bloqué. C'est la bonne façon "
        "d'y arriver et le mauvais endroit où s'arrêter : une machine laissée en permissif est "
        "une machine où quelqu'un comptait revenir.",

    "A macOS platform protection is switched off":
        "Une protection de la plateforme macOS est désactivée",
    "{} of the protections macOS enables by default are off. Turning either of them off takes a "
    "deliberate step, so somebody did this.":
        "{} des protections que macOS active par défaut sont désactivées. Désactiver l'une ou "
        "l'autre demande une démarche délibérée : quelqu'un l'a donc fait.",
    "{} of the protections macOS enables by default is off. Turning either of them off takes a "
    "deliberate step, so somebody did this.":
        "{} des protections que macOS active par défaut est désactivée. Désactiver l'une ou "
        "l'autre demande une démarche délibérée : quelqu'un l'a donc fait.",
    "Turn it back on. Neither can be disabled by accident, so find out why it was.":
        "Réactivez-la. Ni l'une ni l'autre ne se désactive par accident : cherchez pourquoi elle "
        "l'a été.",
    "Neither of these can be turned off by an application or by a mistake. SIP takes a reboot "
    "into recovery, and Gatekeeper takes an administrator running a command on purpose.":
        "Aucune des deux ne peut être désactivée par une application ni par erreur. SIP demande "
        "un redémarrage en mode recovery, et Gatekeeper demande qu'un administrateur lance une "
        "commande exprès.",
    "So the question is not how to turn it back on, it is who turned it off and whether whatever "
    "needed it turned off is still on the machine.":
        "La question n'est donc pas comment la réactiver, c'est qui l'a désactivée et si ce qui "
        "avait besoin qu'elle le soit est toujours sur la machine.",
    "SIP goes back on from recovery mode: reboot holding Command-R, open Terminal, run csrutil "
    "enable.":
        "SIP se réactive depuis le mode recovery : redémarrez en maintenant Command-R, ouvrez le "
        "Terminal, lancez csrutil enable.",

    "Legacy network protocols are still enabled":
        "Des protocoles réseau hérités sont toujours activés",
    "{} protocol(s) that modern Windows does not need are still available. Both are enabled by "
    "inheritance rather than by decision: they are what a machine does when nobody has said "
    "otherwise.":
        "{} protocole(s) dont un Windows moderne n'a pas besoin sont toujours disponibles. Les "
        "deux sont activés par héritage plutôt que par décision : c'est ce que fait une machine "
        "quand personne n'a dit le contraire.",
    "Turn off the ones nothing on this network still needs.":
        "Désactivez ceux dont plus rien sur ce réseau n'a besoin.",
    "Neither of these is here because somebody wanted it. They are the defaults, kept for "
    "equipment that mostly no longer exists.":
        "Aucun des deux n'est là parce que quelqu'un l'a voulu. Ce sont les valeurs par défaut, "
        "conservées pour du matériel qui, pour l'essentiel, n'existe plus.",
    "SMBv1: check first whether anything still speaks it. A printer or a NAS from before 2015 "
    "might, and turning it off will break that before it breaks anything else.":
        "SMBv1 : vérifiez d'abord si quelque chose le parle encore. Une imprimante ou un NAS "
        "d'avant 2015 le peut, et le désactiver cassera cela avant de casser autre chose.",
    "LLMNR is the one worth doing first. It costs nothing, nothing modern uses it, and it is the "
    "first step of the most common attack on a Windows network: answer for a name that does not "
    "resolve, collect the hash that is offered, crack it or relay it.":
        "LLMNR est celui qu'il vaut mieux traiter en premier. Cela ne coûte rien, rien de moderne "
        "ne l'utilise, et c'est la première étape de l'attaque la plus courante sur un réseau "
        "Windows : répondre à la place d'un nom qui ne résout pas, récolter l'empreinte offerte, "
        "la casser ou la relayer.",

    "Windows is not protecting stored credentials":
        "Windows ne protège pas les identifiants stockés",
    "{} protection(s) around the credentials in memory are missing. On a machine that is part of "
    "a domain, these are what decides whether one compromised workstation becomes the whole "
    "network.":
        "{} protection(s) autour des identifiants en mémoire manquent. Sur une machine membre "
        "d'un domaine, ce sont elles qui décident si un poste compromis devient tout le réseau.",
    "Start with WDigest if it is listed. It is one registry value and it has no downside.":
        "Commencez par WDigest s'il est listé. C'est une valeur de registre et cela n'a aucun "
        "inconvénient.",
    "WDigest first if it is in the list below. It is a protocol from 2003 that stores passwords "
    "in memory in a recoverable form, it is off by default on anything modern, and a value that "
    "switches it back on was put there deliberately or by something that wanted it.":
        "WDigest d'abord s'il est dans la liste ci-dessous. C'est un protocole de 2003 qui garde "
        "les mots de passe en mémoire sous une forme récupérable, il est désactivé par défaut sur "
        "tout ce qui est moderne, et une valeur qui le réactive a été posée là exprès ou par "
        "quelque chose qui le voulait.",
    "LSA protection stops a process running as SYSTEM from reading the credential store. Turn it "
    "on in audit mode first: a badly written smartcard or antivirus driver will be blocked by "
    "it, and audit mode tells you which before it breaks a login.":
        "La protection LSA empêche un processus tournant en SYSTEM de lire le magasin "
        "d'identifiants. Activez-la d'abord en mode audit : un pilote de carte à puce ou "
        "d'antivirus mal écrit sera bloqué par elle, et le mode audit vous dit lequel avant "
        "qu'une connexion ne casse.",
    "Credential Guard needs virtualisation-based security, which needs Secure Boot, which is the "
    "other finding this module produces. They go together and they are worth doing together.":
        "Credential Guard a besoin de la sécurité basée sur la virtualisation, qui a besoin de "
        "Secure Boot, qui est l'autre constat que produit ce module. Ils vont ensemble et méritent "
        "d'être traités ensemble.",

    "Secure Boot is off": "Secure Boot est désactivé",
    "The firmware is not checking a signature on what it boots, so a bootloader or a kernel "
    "replaced on disk starts exactly like the real one. It is also what several of the other "
    "protections on this machine are built on top of.":
        "Le micrologiciel ne vérifie aucune signature sur ce qu'il démarre : un chargeur "
        "d'amorçage ou un noyau remplacé sur le disque démarre exactement comme le vrai. C'est "
        "aussi ce sur quoi reposent plusieurs des autres protections de cette machine.",
    "Turn it on in firmware, once you know the machine will still boot.":
        "Activez-le dans le micrologiciel, une fois que vous savez que la machine démarrera "
        "encore.",
    "This is the check that everything above the firmware rests on. Without it, the layer that "
    "decides what is trusted is itself unverified.":
        "C'est le contrôle sur lequel repose tout ce qui est au-dessus du micrologiciel. Sans "
        "lui, la couche qui décide de ce qui est de confiance n'est elle-même pas vérifiée.",
    "It is a firmware setting rather than an operating system one, so it is turned on from the "
    "setup screen at boot and not from a command.":
        "C'est un réglage du micrologiciel et non du système d'exploitation : il s'active depuis "
        "l'écran de configuration au démarrage, pas depuis une commande.",
    "Check first that the machine will boot with it on. A Linux with an out-of-tree module — an "
    "Nvidia driver, VirtualBox — needs those modules signed and enrolled, and turning Secure "
    "Boot on before doing that leaves you at a firmware screen rather than at a login prompt.":
        "Vérifiez d'abord que la machine démarrera une fois activé. Un Linux avec un module hors "
        "arbre — un pilote Nvidia, VirtualBox — a besoin que ces modules soient signés et "
        "enregistrés, et activer Secure Boot avant de l'avoir fait vous laisse devant un écran de "
        "micrologiciel plutôt que devant une invite de connexion.",
    "On Windows, Credential Guard and virtualisation-based security both need this before they "
    "will run at all.":
        "Sur Windows, Credential Guard et la sécurité basée sur la virtualisation en ont tous "
        "deux besoin avant même de pouvoir démarrer.",

    "Secure Boot state could not be read": "L'état de Secure Boot n'a pas pu être lu",
    "This machine booted through UEFI, where Secure Boot is a question worth asking, and the "
    "answer was not readable. Treat it as unknown rather than as on.":
        "Cette machine a démarré en UEFI, où Secure Boot est une question qui mérite d'être "
        "posée, et la réponse n'était pas lisible. Traitez-la comme une inconnue et non comme un "
        "oui.",
    "Check it by hand. It takes one command and it needs privileges.":
        "Vérifiez-le à la main. Cela tient en une commande et cela demande des privilèges.",
    "The EFI variable that holds this is readable only by root, and the registry value behind it "
    "on Windows only by an administrator.":
        "La variable EFI qui porte cette information n'est lisible que par root, et la valeur de "
        "registre correspondante sous Windows que par un administrateur.",
    "It matters beyond itself: Credential Guard and virtualisation-based security will not run "
    "without it.":
        "Cela dépasse la question elle-même : Credential Guard et la sécurité basée sur la "
        "virtualisation ne démarreront pas sans lui.",

    "A TLS interception certificate is trusted by this machine":
        "Un certificat d'interception TLS est approuvé par cette machine",
    "{} trusted certificate authority(ies) are named after a product that decrypts TLS. This "
    "machine's HTTPS traffic can be read by whatever holds the matching key.":
        "{} autorité(s) de certification approuvées portent le nom d'un produit qui déchiffre le "
        "TLS. Le trafic HTTPS de cette machine peut être lu par ce qui détient la clé "
        "correspondante.",
    "Confirm this is your organisation's, and remove it if it is not.":
        "Confirmez qu'il s'agit bien de celui de votre organisation, et retirez-le sinon.",
    "This is not automatically wrong. A great many companies terminate TLS at the perimeter and "
    "install their own authority on every machine, on purpose, and it is the reason this check "
    "is high rather than critical.":
        "Ce n'est pas automatiquement anormal. Beaucoup d'entreprises terminent le TLS au "
        "périmètre et installent leur propre autorité sur chaque machine, délibérément, et c'est "
        "la raison pour laquelle ce contrôle est élevé et non critique.",
    "It is wrong when nobody can tell you which of those two it is. An authority in this store "
    "can issue a certificate for any site that this machine will accept without warning, "
    "including the ones you log into.":
        "C'est anormal quand personne ne peut vous dire lequel des deux c'est. Une autorité dans "
        "ce magasin peut émettre pour n'importe quel site un certificat que cette machine "
        "acceptera sans avertissement, y compris ceux où vous vous connectez.",
    "A developer proxy left trusted after an afternoon of debugging is the common version of "
    "this, and it is a key sitting on the disk that signs anything.":
        "Un proxy de développement laissé approuvé après une après-midi de débogage en est la "
        "version courante, et c'est une clé posée sur le disque qui signe n'importe quoi.",
    "If it is not accounted for, remove it and then treat every credential typed into a browser "
    "on this machine as having been readable.":
        "Si personne n'en rend compte, retirez-le puis considérez que chaque identifiant tapé "
        "dans un navigateur sur cette machine a été lisible.",

    "Certificate authorities added to this machine":
        "Autorités de certification ajoutées à cette machine",
    "{} certificate authority(ies) were added here rather than shipped with the system. Each one "
    "can sign a certificate for any site, and this machine will accept it.":
        "{} autorité(s) de certification ont été ajoutées ici plutôt que livrées avec le système. "
        "Chacune peut signer un certificat pour n'importe quel site, et cette machine "
        "l'acceptera.",
    "Account for each one. This is a short list and it is worth reading once.":
        "Rendez compte de chacune. C'est une courte liste et elle mérite une lecture.",
    "The authorities a distribution ships are updated with it and are not what this is about. "
    "These are the ones a person or a policy put here.":
        "Les autorités livrées par une distribution sont mises à jour avec elle et ne sont pas le "
        "sujet. Celles-ci sont celles qu'une personne ou une stratégie a posées ici.",
    "Every one of them can issue a certificate for any name on the internet that this machine "
    "will trust without complaint. That is what a certificate authority is, and it is why the "
    "list should be short and known.":
        "Chacune peut émettre, pour n'importe quel nom sur Internet, un certificat que cette "
        "machine approuvera sans broncher. C'est ce qu'est une autorité de certification, et "
        "c'est pourquoi la liste doit être courte et connue.",
    "An internal CA for internal services is the ordinary reason. One nobody can account for is "
    "not.":
        "Une AC interne pour des services internes en est la raison ordinaire. Une dont personne "
        "ne rend compte, non.",

    "There would be little to read afterwards": "Il y aurait peu à lire après coup",
    "{} of the things that decide whether an incident can be investigated are not in place. None "
    "of them stops anything; they decide whether the question 'what happened' has an answer.":
        "{} des éléments qui décident si un incident peut être investigué ne sont pas en place. "
        "Aucun n'empêche quoi que ce soit ; ils décident si la question « que s'est-il passé » a "
        "une réponse.",
    "Make the journal persistent first. It is one directory and one restart.":
        "Rendez d'abord le journal persistant. C'est un répertoire et un redémarrage de service.",
    "A persistent journal is the cheap half: create /var/log/journal, restart the service, and "
    "the log stops ending at every reboot. Give it a size limit at the same time so it cannot "
    "fill the disk.":
        "Un journal persistant est la moitié bon marché : créez /var/log/journal, redémarrez le "
        "service, et le journal cesse de s'arrêter à chaque redémarrage. Donnez-lui une limite de "
        "taille dans la foulée pour qu'il ne remplisse pas le disque.",
    "auditd is the expensive half, in disk and in noise, and it is the one that answers questions "
    "the application logs cannot. Start with the rules your distribution ships rather than "
    "writing your own.":
        "auditd est la moitié coûteuse, en disque et en bruit, et c'est celle qui répond aux "
        "questions auxquelles les journaux applicatifs ne répondent pas. Commencez par les règles "
        "que livre votre distribution plutôt que d'écrire les vôtres.",
    "Both of these are worth doing before you need them, which is the only time they can be "
    "done.":
        "Les deux méritent d'être faits avant d'en avoir besoin, ce qui est le seul moment où on "
        "peut les faire.",

    "PowerShell is not recording what it runs":
        "PowerShell n'enregistre pas ce qu'il exécute",
    "Script block logging is off, so PowerShell writes down that it ran and not what it ran. "
    "Almost everything that attacks Windows is delivered as PowerShell, usually encoded, and "
    "this is the setting that decides whether it can be read back.":
        "La journalisation des blocs de script est désactivée : PowerShell note qu'il s'est "
        "exécuté, pas ce qu'il a exécuté. Presque tout ce qui attaque Windows est livré en "
        "PowerShell, en général encodé, et c'est ce réglage qui décide si cela peut être relu.",
    "Turn it on. It costs a registry value and it is the difference between an investigation and "
    "a guess.":
        "Activez-la. Cela coûte une valeur de registre et c'est la différence entre une enquête "
        "et une supposition.",
    "This does not stop anything. It means that after something happens there is a record of "
    "what was run rather than a record that something was.":
        "Cela n'empêche rien. Cela veut dire qu'après coup il existe une trace de ce qui a été "
        "exécuté, et non une trace que quelque chose l'a été.",
    "It logs the script after PowerShell has decoded and deobfuscated it, which is the entire "
    "point: what gets written down is what actually ran, not the base64 it arrived as.":
        "Elle journalise le script après que PowerShell l'a décodé et désobscurci, et c'est tout "
        "l'intérêt : ce qui est écrit est ce qui s'est réellement exécuté, pas le base64 dans "
        "lequel il est arrivé.",
    "Event log 4104, in Microsoft-Windows-PowerShell/Operational. Give that log a size worth "
    "having before you turn this on, or it will hold about a day.":
        "Événement 4104, dans Microsoft-Windows-PowerShell/Operational. Donnez à ce journal une "
        "taille qui vaille la peine avant d'activer ceci, sinon il tiendra environ une journée.",
}


# -- secrets ---------------------------------------------------------------

SECRETS = {
    "Credential files on this machine": "Fichiers d'identifiants sur cette machine",
    "{} file(s) here hold a credential for something else: cloud accounts, clusters, registries, "
    "repositories. This is the list of what leaves with the machine.":
        "{} fichier(s) ici portent un identifiant vers autre chose : comptes cloud, clusters, "
        "registres, dépôts. C'est la liste de ce qui part avec la machine.",
    "Worth knowing rather than worth fixing. It is the blast radius, written down.":
        "Bon à savoir plutôt qu'à corriger. C'est le rayon d'impact, écrit noir sur blanc.",
    "Nothing here is wrong. The point of the list is that it answers, in advance, the question "
    "people ask after a laptop is stolen: what else did they get.":
        "Rien ici n'est anormal. L'intérêt de cette liste est qu'elle répond, à l'avance, à la "
        "question que l'on pose après le vol d'un portable : qu'ont-ils eu d'autre.",
    "Read it and ask which of these still need to exist. A cloud credentials file from a project "
    "that ended two years ago is the cheapest thing on the list to remove.":
        "Lisez-la et demandez-vous lesquels ont encore lieu d'exister. Un fichier d'identifiants "
        "cloud d'un projet terminé il y a deux ans est ce qu'il y a de moins coûteux à retirer.",
    "Long-lived keys are the ones worth replacing with something that expires. Most of these "
    "files have a short-lived equivalent now, and the file exists because the long-lived way was "
    "the way when it was set up.":
        "Les clés de longue durée sont celles qu'il vaut la peine de remplacer par quelque chose "
        "qui expire. La plupart de ces fichiers ont aujourd'hui un équivalent à courte durée, et "
        "le fichier existe parce que la voie longue durée était la voie au moment de sa mise en "
        "place.",

    "Secrets typed on a command line and kept in the history":
        "Secrets tapés sur une ligne de commande et conservés dans l'historique",
    "{} line(s) across {} history file(s) look like a credential was typed as an argument. The "
    "history file records it, and the line numbers are below; the values are not, and are not "
    "anywhere in this report.":
        "{} ligne(s) réparties sur {} fichier(s) d'historique ressemblent à un identifiant tapé "
        "en argument. Le fichier d'historique le consigne, et les numéros de ligne sont plus "
        "bas ; les valeurs, elles, n'y sont pas, et ne sont nulle part dans ce rapport.",
    "Rotate what was typed, then stop typing it. The history file is the smaller half.":
        "Faites tourner ce qui a été tapé, puis cessez de le taper. Le fichier d'historique est "
        "la moitié la moins grave.",
    "Read the lines the numbers point at, on the machine, and confirm what they are. The match "
    "is a shape rather than a fact: --password-file and --password are the same shape.":
        "Lisez sur la machine les lignes que les numéros désignent, et confirmez ce qu'elles "
        "sont. La correspondance est une forme, pas un fait : --password-file et --password ont "
        "la même forme.",
    "For anything real, rotate it. A password in a history file has also been in the process "
    "list, where every user on the machine could read it while the command ran, and quite "
    "possibly in a log.":
        "Pour tout ce qui est réel, faites-le tourner. Un mot de passe dans un fichier "
        "d'historique est aussi passé par la liste des processus, où chaque utilisateur de la "
        "machine pouvait le lire pendant l'exécution de la commande, et fort probablement par un "
        "journal.",
    "Then remove the lines. In bash, deleting from ~/.bash_history is not enough while the shell "
    "is running, because it rewrites the file on exit; history -d, then history -w.":
        "Puis supprimez les lignes. Sous bash, effacer dans ~/.bash_history ne suffit pas tant "
        "que le shell tourne, car il réécrit le fichier en sortant : history -d, puis history -w.",
    "A leading space keeps a command out of the history when HISTCONTROL includes ignorespace, "
    "which is the habit worth having for the next one.":
        "Une espace en début de ligne tient une commande hors de l'historique quand HISTCONTROL "
        "contient ignorespace, et c'est l'habitude qui vaut la peine d'être prise pour la "
        "prochaine fois.",

    "SSH private keys with no passphrase": "Clés privées SSH sans phrase de passe",
    "{} private key(s) are stored unencrypted, so the file is the whole secret. Anyone who ends "
    "up with a copy can use it, with nothing else to get past. {} of them can also be read by "
    "other accounts on this machine.":
        "{} clé(s) privée(s) sont stockées non chiffrées : le fichier est tout le secret. "
        "Quiconque se retrouve avec une copie peut s'en servir, sans rien d'autre à franchir. {} "
        "d'entre elles sont en plus lisibles par d'autres comptes de cette machine.",
    "{} private key(s) are stored unencrypted, so the file is the whole secret. Anyone who ends "
    "up with a copy can use it, with nothing else to get past.":
        "{} clé(s) privée(s) sont stockées non chiffrées : le fichier est tout le secret. "
        "Quiconque se retrouve avec une copie peut s'en servir, sans rien d'autre à franchir.",
    "Add a passphrase. It takes one command and does not change the key.":
        "Ajoutez une phrase de passe. Cela tient en une commande et ne change pas la clé.",
    "ssh-keygen -p adds a passphrase to a key that is already there. It does not generate a new "
    "key, so nothing you have already authorised stops working.":
        "ssh-keygen -p ajoute une phrase de passe à une clé déjà en place. Il ne génère pas de "
        "nouvelle clé : rien de ce que vous avez déjà autorisé ne cesse de fonctionner.",
    "The usual objection is having to type it. ssh-agent is the answer: type it once per session "
    "rather than once per connection, which is what an unencrypted key was buying.":
        "L'objection habituelle est d'avoir à la taper. ssh-agent est la réponse : une fois par "
        "session plutôt qu'une fois par connexion, ce qui est exactement ce qu'achetait une clé "
        "non chiffrée.",
    "A passphrase protects the file, not the session. If you believe a copy of the key has "
    "already left this machine, change the key rather than the passphrase.":
        "Une phrase de passe protège le fichier, pas la session. Si vous pensez qu'une copie de "
        "la clé a déjà quitté cette machine, changez la clé plutôt que la phrase de passe.",
    "The report names the files. It does not contain any of them, and neither should anything "
    "you paste this into.":
        "Le rapport nomme les fichiers. Il n'en contient aucun, et ce dans quoi vous le collerez "
        "ne devrait pas non plus.",

    "Private keys readable by other accounts":
        "Clés privées lisibles par d'autres comptes",
    "{} private key file(s) can be read by somebody other than their owner. ssh itself refuses "
    "to use a key with permissions this loose, which means either it is not being used or "
    "something is overriding that.":
        "{} fichier(s) de clé privée sont lisibles par quelqu'un d'autre que leur propriétaire. "
        "ssh lui-même refuse d'utiliser une clé aux permissions aussi larges : soit elle ne sert "
        "pas, soit quelque chose passe outre.",
    "chmod 600, and work out how they got that way.":
        "chmod 600, puis comprenez comment elles en sont arrivées là.",
    "ssh refuses to use a private key that is group or world readable, and says so, so a key in "
    "this state is either unused or being read by something that does not check.":
        "ssh refuse d'utiliser une clé privée lisible par le groupe ou par tous, et il le dit : "
        "une clé dans cet état est soit inutilisée, soit lue par quelque chose qui ne vérifie "
        "pas.",
    "The usual cause is a copy: restored from a backup, extracted from an archive, or written by "
    "a script with a permissive umask. Whatever did it will do it again.":
        "La cause habituelle est une copie : restaurée d'une sauvegarde, extraite d'une archive, "
        "ou écrite par un script avec un umask permissif. Ce qui l'a fait le refera.",
    "Fix the directory as well as the files. A ~/.ssh anyone can list is most of the way to a "
    "~/.ssh anyone can read.":
        "Corrigez le répertoire autant que les fichiers. Un ~/.ssh que n'importe qui peut lister "
        "est déjà l'essentiel du chemin vers un ~/.ssh que n'importe qui peut lire.",

    "Credential files readable by every account on this machine":
        "Fichiers d'identifiants lisibles par tous les comptes de cette machine",
    "{} file(s) that exist to hold a credential can be read by somebody other than their owner. "
    "Each one is a working login to something that is not this machine.":
        "{} fichier(s) qui existent pour porter un identifiant sont lisibles par quelqu'un "
        "d'autre que leur propriétaire. Chacun est un accès valide à autre chose que cette "
        "machine.",
    "chmod 600 each of them, then rotate what was in them.":
        "chmod 600 sur chacun, puis faites tourner ce qu'ils contenaient.",
    "Fixing the permission stops the next person reading it. It does nothing about anybody who "
    "already has, and you cannot tell from here whether anybody did.":
        "Corriger la permission empêche le prochain de lire. Cela ne fait rien contre quiconque a "
        "déjà lu, et d'ici vous ne pouvez pas savoir si quelqu'un l'a fait.",
    "So the order is: tighten the file, then rotate the credential. On a shared machine, or one "
    "with an account you do not fully trust, treat the rotation as the real work.":
        "L'ordre est donc : resserrer le fichier, puis faire tourner l'identifiant. Sur une "
        "machine partagée, ou qui porte un compte auquel vous ne faites pas pleinement confiance, "
        "considérez la rotation comme le vrai travail.",
    "Look at what created each file. A deployment script running with umask 022 will put the "
    "permission straight back.":
        "Regardez ce qui a créé chaque fichier. Un script de déploiement tournant avec un umask à "
        "022 remettra la permission aussitôt.",

    "Secret-shaped files readable by other accounts":
        "Fichiers en forme de secret lisibles par d'autres comptes",
    "{} file(s) whose name says they hold a secret — an environment file, a certificate key, a "
    "service account — can be read by somebody other than their owner.":
        "{} fichier(s) dont le nom dit qu'ils portent un secret — un fichier d'environnement, une "
        "clé de certificat, un compte de service — sont lisibles par quelqu'un d'autre que leur "
        "propriétaire.",
    "Tighten the permissions, then check whether the contents are still valid.":
        "Resserrez les permissions, puis vérifiez si le contenu est encore valide.",
    "The name is the evidence here, not the contents: nothing opened these files and nothing "
    "read what is in them. Some will turn out to be empty or to be examples.":
        "Ici la preuve est le nom, pas le contenu : rien n'a ouvert ces fichiers et rien n'a lu "
        "ce qu'il y a dedans. Certains se révéleront vides ou n'être que des exemples.",
    "For the ones that are real, the permission is the quick fix and the credential inside is "
    "the slow one.":
        "Pour ceux qui sont réels, la permission est le correctif rapide et l'identifiant à "
        "l'intérieur est le correctif lent.",
    "A .env file in a project directory usually got its permissions from git checkout and the "
    "umask at the time, which means every other checkout on this machine has them too.":
        "Un fichier .env dans un répertoire de projet tient en général ses permissions du git "
        "checkout et de l'umask du moment, ce qui veut dire que tous les autres checkouts de "
        "cette machine les ont aussi.",

    "Some home directories could not be read":
        "Certains répertoires personnels n'ont pas pu être lus",
    "{} of the {} home directories on this machine were not readable, so the keys, credentials "
    "and history in them were not looked at. What this module found covers the rest.":
        "{} des {} répertoires personnels de cette machine n'étaient pas lisibles : les clés, "
        "les identifiants et l'historique qu'ils contiennent n'ont pas été regardés. Ce que ce "
        "module a trouvé couvre le reste.",
    "Re-run elevated if you want the whole machine rather than one account.":
        "Relancez avec les privilèges si vous voulez la machine entière plutôt qu'un seul compte.",
    "A process can read one home directory without privileges: its own. Everything this module "
    "says is therefore about that one unless it was run elevated.":
        "Un processus peut lire un répertoire personnel sans privilèges : le sien. Tout ce que "
        "dit ce module ne porte donc que sur celui-là, sauf s'il a été lancé avec les privilèges.",
    "On a shared machine, or one with service accounts that hold deploy keys, the accounts that "
    "were skipped are usually the ones worth looking at.":
        "Sur une machine partagée, ou qui porte des comptes de service détenant des clés de "
        "déploiement, les comptes sautés sont en général ceux qui méritent d'être regardés.",

    "The search for loose secrets did not finish":
        "La recherche de secrets épars n'est pas allée au bout",
    "The walk stopped after {} directories, in {}. Whatever is past that point was not looked at.":
        "Le parcours s'est arrêté après {} répertoires, dans {}. Ce qui se trouve au-delà n'a pas "
        "été regardé.",
    "Run the search by hand over the part that matters, where nothing is counting.":
        "Lancez la recherche à la main sur la partie qui compte, là où rien ne chronomètre.",
    "The limit is there because a home directory can contain anything, and a walk over one is "
    "otherwise the slowest thing in the audit by a wide margin.":
        "La limite est là parce qu'un répertoire personnel peut contenir n'importe quoi, et qu'en "
        "parcourir un est sinon, et de loin, la chose la plus lente de l'audit.",
    "The walk also stops at four levels deep and skips the directories that hold other people's "
    "files: node_modules, virtualenvs, package caches. A key inside one of those came with a "
    "package and is a different problem.":
        "Le parcours s'arrête aussi à quatre niveaux de profondeur et saute les répertoires qui "
        "contiennent les fichiers des autres : node_modules, environnements virtuels, caches de "
        "paquets. Une clé dans l'un d'eux est venue avec un paquet, et c'est un autre problème.",
    "The command below is the same search, unbounded, over whichever directory you actually care "
    "about.":
        "La commande ci-dessous est la même recherche, sans borne, sur le répertoire qui vous "
        "intéresse vraiment.",
}


# -- files -----------------------------------------------------------------

FILES = {
    "Unattended install answer file left on disk":
        "Fichier de réponses d'installation sans surveillance laissé sur le disque",
    "{} answer file(s) from the original install are still there, and at least one contains a "
    "password field.":
        "{} fichier(s) de réponses de l'installation d'origine sont encore là, et au moins l'un "
        "d'eux contient un champ de mot de passe.",
    "{} answer file(s) from the original install are still there.":
        "{} fichier(s) de réponses de l'installation d'origine sont encore là.",
    "Delete these files once the machine is deployed. They are readable by every user.":
        "Supprimez ces fichiers une fois la machine déployée. Ils sont lisibles par tous les "
        "utilisateurs.",
    "Read the file. Answer files often carry the local administrator password used to build the "
    "image, and often in plain text.":
        "Lisez le fichier. Les fichiers de réponses portent souvent le mot de passe de "
        "l'administrateur local utilisé pour construire l'image, et souvent en clair.",
    "If there is a password in it, change that password everywhere it was used. The same image "
    "usually produced more than one machine, so it is probably the same password on all of them.":
        "S'il contient un mot de passe, changez-le partout où il a servi. La même image a "
        "d'ordinaire produit plus d'une machine : c'est probablement le même mot de passe sur "
        "toutes.",
    "Delete the file. The install is over and nothing needs it any more.":
        "Supprimez le fichier. L'installation est finie et plus rien n'en a besoin.",

    "The search for {} did not finish": "La recherche de {} n'est pas allée au bout",
    "world-writable files": "fichiers inscriptibles par tous",
    "recently modified files": "fichiers récemment modifiés",
    "{} directories were still being walked when the timeout was reached: {}. Whatever is under "
    "them was not checked.":
        "{} répertoires étaient encore en cours de parcours quand le délai a expiré : {}. Ce "
        "qu'ils contiennent n'a pas été vérifié.",
    "{} directory was still being walked when the timeout was reached: {}. Whatever is under "
    "them was not checked.":
        "{} répertoire était encore en cours de parcours quand le délai a expiré : {}. Ce qu'il "
        "contient n'a pas été vérifié.",
    "Run the search by hand, where it can take as long as it needs.":
        "Lancez la recherche à la main, là où elle peut prendre le temps qu'il lui faut.",
    "The timeout exists so one slow filesystem cannot hold up the whole audit. A network mount, "
    "or a filesystem with a very large number of small files, is the usual reason it is reached.":
        "Le délai existe pour qu'un système de fichiers lent ne retienne pas tout l'audit. Un "
        "montage réseau, ou un système de fichiers avec un très grand nombre de petits fichiers, "
        "est la raison habituelle pour laquelle il est atteint.",
    "The result is not that there was nothing there. It is that nobody looked, and the score "
    "above is optimistic by exactly that much.":
        "Le résultat n'est pas qu'il n'y avait rien. C'est que personne n'a regardé, et le score "
        "ci-dessus est optimiste d'exactement cela.",
    "The commands below are the same searches with no clock on them.":
        "Les commandes ci-dessous sont les mêmes recherches, sans chronomètre.",

    "Many system files modified in last 24h":
        "Beaucoup de fichiers système modifiés dans les 24 dernières heures",
    "System files modified in last 24h":
        "Fichiers système modifiés dans les 24 dernières heures",
    "{} file(s) in system directories were modified in the last 24 hours.":
        "{} fichier(s) dans des répertoires système ont été modifiés dans les 24 dernières "
        "heures.",
    "Work out whether an update explains this, then look at whatever it does not.":
        "Déterminez si une mise à jour explique ceci, puis regardez ce qu'elle n'explique pas.",
    "If you updated the system in the last day, this is that update and there is nothing to do.":
        "Si vous avez mis le système à jour dans la journée écoulée, c'est cette mise à jour et "
        "il n'y a rien à faire.",
    "If you did not, compare the files against what the package manager expects them to be. "
    "Anything modified that no package owns is the interesting part.":
        "Sinon, comparez les fichiers à ce que le gestionnaire de paquets attend d'eux. Ce qui "
        "est modifié et qu'aucun paquet ne possède est la partie intéressante.",
    "Check the timestamps for a cluster. Files changed within the same minute, outside an update "
    "window, is what an install looks like.":
        "Regardez si les horodatages se regroupent. Des fichiers modifiés dans la même minute, "
        "hors d'une fenêtre de mise à jour, c'est à cela que ressemble une installation.",
    "If Windows Update ran in the last day, this is that update.":
        "Si Windows Update s'est exécuté dans la journée écoulée, c'est cette mise à jour.",
    "If not, check the files are still the ones Microsoft signed. sfc compares them against the "
    "component store.":
        "Sinon, vérifiez que les fichiers sont bien encore ceux que Microsoft a signés. sfc les "
        "compare au magasin de composants.",
    "Look at the timestamps for a cluster outside an update window.":
        "Cherchez un regroupement d'horodatages hors d'une fenêtre de mise à jour.",

    "World-writable files in sensitive directories":
        "Fichiers inscriptibles par tous dans des répertoires sensibles",
    "{} world-writable file(s) found in system directories.":
        "{} fichier(s) inscriptibles par tous trouvés dans des répertoires système.",
    "Take the world-write bit off, and check what runs these files.":
        "Retirez le bit d'écriture pour tous, et vérifiez ce qui exécute ces fichiers.",
    "Take the world-write bit off each file.":
        "Retirez le bit d'écriture pour tous sur chaque fichier.",
    "Check whether anything running as root reads or executes those files. A world-writable "
    "script in a root cron job is a root shell for any user on the machine.":
        "Vérifiez si quelque chose tournant en root lit ou exécute ces fichiers. Un script "
        "inscriptible par tous dans une tâche cron de root est un shell root pour n'importe quel "
        "utilisateur de la machine.",
    "Look at who owns them and how they got that way, or the next package install puts them "
    "back.":
        "Regardez qui les possède et comment ils en sont arrivés là, sinon la prochaine "
        "installation de paquet les remettra.",

    "Overly permissive file permissions": "Permissions de fichier trop larges",
    "{} sensitive file(s) have permissions more permissive than recommended.":
        "{} fichier(s) sensibles ont des permissions plus larges que ce qui est recommandé.",
    "Restrict permissions on sensitive files to their recommended values.":
        "Ramenez les permissions des fichiers sensibles à leurs valeurs recommandées.",
    "Put each file back to the mode listed in the evidence below.":
        "Remettez chaque fichier au mode listé dans les éléments ci-dessous.",
    "Check the owner and group as well as the mode. A /etc/shadow that is mode 640 but owned by "
    "the wrong group is still readable by the wrong people.":
        "Vérifiez le propriétaire et le groupe autant que le mode. Un /etc/shadow en 640 mais "
        "détenu par le mauvais groupe reste lisible par les mauvaises personnes.",
    "If a configuration management tool sets these, fix it there too.":
        "Si un outil de gestion de configuration les définit, corrigez-le là aussi.",

    "Readable history files detected": "Fichiers d'historique lisibles détectés",
    "{} history file(s) are readable by other users.":
        "{} fichier(s) d'historique sont lisibles par d'autres utilisateurs.",
    "Read them for credentials first, then restrict them to their owner.":
        "Lisez-les d'abord à la recherche d'identifiants, puis restreignez-les à leur "
        "propriétaire.",
    "Read the files first. Shell history holds whatever was typed, and a password given on a "
    "command line is in there verbatim.":
        "Lisez d'abord les fichiers. L'historique du shell garde tout ce qui a été tapé, et un "
        "mot de passe donné en ligne de commande s'y trouve mot pour mot.",
    "Change any credential you find. Fixing the permissions does not undo who has already read "
    "it.":
        "Changez tout identifiant que vous y trouvez. Corriger les permissions ne défait pas qui "
        "l'a déjà lu.",
    "Set the mode to 600 and check the home directory itself is not group readable.":
        "Mettez le mode à 600 et vérifiez que le répertoire personnel lui-même n'est pas lisible "
        "par le groupe.",

    "Program directories writable by any user":
        "Répertoires de programmes inscriptibles par n'importe quel utilisateur",
    "{} directory(ies) under Program Files can be modified by ordinary users.":
        "{} répertoire(s) sous Program Files peuvent être modifiés par des utilisateurs "
        "ordinaires.",
    "Take the write permission back from ordinary users.":
        "Retirez la permission d'écriture aux utilisateurs ordinaires.",
    "Anything a standard user can write into, and that an installer or a service later runs "
    "from, is a way to become SYSTEM. That is what this is really about.":
        "Tout ce dans quoi un utilisateur standard peut écrire, et depuis quoi un installeur ou "
        "un service exécutera plus tard quelque chose, est un moyen de devenir SYSTEM. C'est de "
        "cela qu'il s'agit vraiment.",
    "Take the write permission back from Users. The command below names the group by SID, since "
    "it is called Utilisateurs or Benutzer depending on the language of the install.":
        "Retirez la permission d'écriture au groupe Utilisateurs. La commande ci-dessous nomme le "
        "groupe par son SID, puisqu'il s'appelle Users ou Benutzer selon la langue de "
        "l'installation.",
    "Find out how it got that permission. Usually an installer set it, and re-running that "
    "installer will set it again.":
        "Cherchez comment il a obtenu cette permission. En général un installeur l'a posée, et "
        "relancer cet installeur la reposera.",

    "Registry hives readable by any user":
        "Ruches de registre lisibles par n'importe quel utilisateur",
    "{} of the SAM, SYSTEM and SECURITY hives can be read by ordinary users.":
        "{} des ruches SAM, SYSTEM et SECURITY sont lisibles par des utilisateurs ordinaires.",
    "Reset the ACL, then delete the shadow copies taken while it was wrong.":
        "Réinitialisez l'ACL, puis supprimez les clichés instantanés pris pendant qu'elle était "
        "fausse.",
    "Reset the ACL on the hives. These files hold the local password hashes, and a readable SAM "
    "is the whole of CVE-2021-36934.":
        "Réinitialisez l'ACL sur les ruches. Ces fichiers portent les empreintes des mots de "
        "passe locaux, et une SAM lisible est à elle seule CVE-2021-36934.",
    "Delete the existing shadow copies. This is the part people skip: a copy taken while the ACL "
    "was wrong is still readable afterwards, which is exactly how the bug was exploited.":
        "Supprimez les clichés instantanés existants. C'est la partie que les gens sautent : une "
        "copie prise pendant que l'ACL était fausse reste lisible après coup, et c'est exactement "
        "ainsi que la faille était exploitée.",
    "Assume the local hashes were exposed and change the local account passwords, including the "
    "administrator's.":
        "Supposez que les empreintes locales ont été exposées et changez les mots de passe des "
        "comptes locaux, celui de l'administrateur compris.",

    "{} PowerShell history file(s) can be read by other users.":
        "{} fichier(s) d'historique PowerShell sont lisibles par d'autres utilisateurs.",
    "PowerShell history is stored in plain text and often contains credentials. Restrict it to "
    "its owner.":
        "L'historique PowerShell est stocké en clair et contient souvent des identifiants. "
        "Restreignez-le à son propriétaire.",
    "Read the file before you restrict it. Anything typed on a command line lives there in plain "
    "text, including the password somebody pasted into a connection string six months ago.":
        "Lisez le fichier avant de le restreindre. Tout ce qui a été tapé en ligne de commande y "
        "vit en clair, y compris le mot de passe que quelqu'un a collé dans une chaîne de "
        "connexion il y a six mois.",
    "Change any credential you find in it. Restricting the file does not un-leak what was "
    "already readable.":
        "Changez tout identifiant que vous y trouvez. Restreindre le fichier ne défait pas la "
        "fuite de ce qui était déjà lisible.",
    "Restrict it to its owner, and consider turning history off for shells where you type "
    "secrets.":
        "Restreignez-le à son propriétaire, et envisagez de désactiver l'historique pour les "
        "shells où vous tapez des secrets.",
}


# -- network ---------------------------------------------------------------

NETWORK = {
    "Listening ports inventory": "Inventaire des ports en écoute",
    "{} port(s) currently listening.": "{} port(s) actuellement en écoute.",
    "Review listening ports regularly.": "Revoyez régulièrement les ports en écoute.",

    "Unable to enumerate listening ports": "Impossible d'énumérer les ports en écoute",
    "Could not retrieve the list of listening ports.":
        "La liste des ports en écoute n'a pas pu être récupérée.",
    "Check permissions for ss/netstat.": "Vérifiez les permissions de ss et netstat.",
    "No socket list came back, so treat this as unknown rather than as nothing listening.":
        "Aucune liste de sockets n'est revenue : traitez ceci comme une inconnue et non comme "
        "l'absence d'écoute.",
    "Run the command by hand and see what it says.":
        "Lancez la commande à la main et voyez ce qu'elle dit.",

    "Ports exposed on all interfaces": "Ports exposés sur toutes les interfaces",
    "{} port(s) are listening on 0.0.0.0/:: (publicly accessible).":
        "{} port(s) écoutent sur 0.0.0.0/:: (accessibles publiquement).",
    "Bind services to 127.0.0.1 or specific interfaces unless public access is required.":
        "Liez les services à 127.0.0.1 ou à des interfaces précises, sauf si un accès public est "
        "nécessaire.",
    "For each port below, find out which process holds it.":
        "Pour chaque port ci-dessous, trouvez quel processus le détient.",
    "If the service has no business being reachable from another machine, bind it to 127.0.0.1 "
    "in its own configuration. That is a better fix than a firewall rule, because it cannot be "
    "undone by someone editing the firewall.":
        "Si le service n'a rien à faire d'être joignable depuis une autre machine, liez-le à "
        "127.0.0.1 dans sa propre configuration. C'est un meilleur correctif qu'une règle de "
        "pare-feu, parce qu'il ne se défait pas quand quelqu'un modifie le pare-feu.",
    "If it does need to be reachable, restrict who can reach it rather than leaving it open to "
    "everything.":
        "S'il doit être joignable, restreignez qui peut l'atteindre plutôt que de le laisser "
        "ouvert à tout.",

    "Suspicious ports detected": "Ports suspects détectés",
    "{} port(s) match known suspicious port numbers.":
        "{} port(s) correspondent à des numéros de port connus pour être suspects.",
    "Investigate immediately. These ports are commonly associated with malicious activity.":
        "Enquêtez immédiatement. Ces ports sont couramment associés à une activité malveillante.",
    "Before you kill anything, write down the process id, the binary path and the parent "
    "process. Killing it first destroys the only evidence of what it was.":
        "Avant de tuer quoi que ce soit, notez l'identifiant du processus, le chemin du binaire "
        "et le processus parent. Le tuer d'abord détruit la seule preuve de ce qu'il était.",
    "Look at where the binary lives and when it was written. A listener out of a temp directory "
    "or a user profile is not a misconfiguration.":
        "Regardez où vit le binaire et quand il a été écrit. Un service en écoute depuis un "
        "répertoire temporaire ou un profil utilisateur n'est pas une erreur de configuration.",
    "If you do not recognise it, take the machine off the network and treat it as compromised "
    "rather than as a port to close.":
        "Si vous ne le reconnaissez pas, sortez la machine du réseau et traitez-la comme "
        "compromise plutôt que comme un port à fermer.",

    "Remote Desktop is listening on all interfaces":
        "Le Bureau à distance écoute sur toutes les interfaces",
    "RDP (port 3389) accepts connections on every interface, which is the front door most "
    "ransomware knocks on.":
        "RDP (port 3389) accepte les connexions sur toutes les interfaces, et c'est la porte "
        "d'entrée à laquelle frappe la plupart des rançongiciels.",
    "Reach RDP through a VPN, or restrict port 3389 to known addresses in Windows Firewall.":
        "Atteignez RDP via un VPN, ou restreignez le port 3389 à des adresses connues dans le "
        "pare-feu Windows.",
    "Decide whether RDP needs to be reachable at all. If nobody connects to this machine "
    "remotely, turn it off entirely.":
        "Décidez si RDP a seulement besoin d'être joignable. Si personne ne se connecte à cette "
        "machine à distance, désactivez-le complètement.",
    "If it is needed, put it behind a VPN, or restrict the firewall rule to the addresses it "
    "should come from. RDP open to the internet is how most ransomware gets in, and changing the "
    "port does not help.":
        "S'il est nécessaire, mettez-le derrière un VPN, ou restreignez la règle de pare-feu aux "
        "adresses d'où il doit venir. RDP ouvert sur Internet est la façon dont entre la plupart "
        "des rançongiciels, et changer de port n'y change rien.",
    "Make sure NLA is required and that every account allowed to use it has a real password.":
        "Assurez-vous que NLA est exigé et que chaque compte autorisé à s'en servir a un vrai mot "
        "de passe.",

    "Windows file sharing and RPC reachable on all interfaces":
        "Partage de fichiers Windows et RPC joignables sur toutes les interfaces",
    "{} Windows management port(s) are listening on every interface.":
        "{} port(s) d'administration Windows écoutent sur toutes les interfaces.",
    "These are on by default. What matters is that the firewall blocks them on public networks.":
        "Ils sont actifs par défaut. Ce qui compte, c'est que le pare-feu les bloque sur les "
        "réseaux publics.",
    "This is how Windows ships, so the question is not whether they listen but who can reach "
    "them.":
        "C'est ainsi que Windows est livré : la question n'est pas s'ils écoutent, mais qui peut "
        "les atteindre.",
    "Check that the public profile blocks inbound by default, and that file sharing is not "
    "allowed through it.":
        "Vérifiez que le profil public bloque le trafic entrant par défaut, et que le partage de "
        "fichiers n'y est pas autorisé.",
    "If this machine shares nothing, turn file and printer sharing off rather than firewalling "
    "around it.":
        "Si cette machine ne partage rien, désactivez le partage de fichiers et d'imprimantes "
        "plutôt que de contourner le problème au pare-feu.",

    "Windows Firewall is off": "Le pare-feu Windows est désactivé",
    "Windows Firewall is off for some profiles":
        "Le pare-feu Windows est désactivé pour certains profils",
    "The firewall is disabled for: {}.": "Le pare-feu est désactivé pour : {}.",
    "Turn the firewall on for every profile, and have it block inbound by default.":
        "Activez le pare-feu pour tous les profils, et faites-lui bloquer le trafic entrant par "
        "défaut.",
    "Turn the firewall on for all three profiles. Public is the one that matters on a network "
    "you do not control.":
        "Activez le pare-feu sur les trois profils. Public est celui qui compte sur un réseau que "
        "vous ne contrôlez pas.",
    "Check the default inbound action is Block, since an enabled firewall that allows everything "
    "inbound is decoration.":
        "Vérifiez que l'action entrante par défaut est Bloquer : un pare-feu activé qui autorise "
        "tout en entrée est décoratif.",
    "If a group policy is turning it off, fix it there instead, or it will be off again after "
    "the next refresh.":
        "Si une stratégie de groupe le désactive, corrigez-la là-bas, sinon il sera de nouveau "
        "désactivé au prochain rafraîchissement.",

    "Firewall state unavailable": "État du pare-feu indisponible",
    "Could not determine whether Windows Firewall is enabled.":
        "Impossible de déterminer si le pare-feu Windows est activé.",
    "The firewall did not answer, which is not the same as being off. Do not read this as "
    "either.":
        "Le pare-feu n'a pas répondu, ce qui n'est pas la même chose qu'être désactivé. Ne lisez "
        "ceci ni dans un sens ni dans l'autre.",
    "Check it by hand, elevated.": "Vérifiez-le à la main, avec les privilèges.",

    "Windows Firewall is enabled": "Le pare-feu Windows est activé",
    "All {} firewall profile(s) are turned on.": "Les {} profils de pare-feu sont activés.",
    "Keep the firewall enabled and review inbound rules regularly.":
        "Gardez le pare-feu activé et revoyez régulièrement les règles entrantes.",

    "No firewall detected": "Aucun pare-feu détecté",
    "No active firewall (UFW, iptables, nftables) was detected.":
        "Aucun pare-feu actif (UFW, iptables, nftables) n'a été détecté.",
    "Put a default-deny inbound policy in place, allowing back only what this machine serves.":
        "Mettez en place une politique entrante de refus par défaut, en réautorisant seulement ce "
        "que cette machine sert.",
    "If you are connected over SSH, allow the SSH port BEFORE enabling the firewall. Enabling a "
    "default-deny policy from a remote session with no rule for it ends the session and does not "
    "give it back.":
        "Si vous êtes connecté en SSH, autorisez le port SSH AVANT d'activer le pare-feu. Activer "
        "une politique de refus par défaut depuis une session distante sans règle pour elle met "
        "fin à la session et ne la rend pas.",
    "Set the default policy to deny inbound and allow outbound, then add back only what this "
    "machine actually serves.":
        "Réglez la politique par défaut sur refus en entrée et autorisation en sortie, puis "
        "réautorisez uniquement ce que cette machine sert réellement.",
    "Check the rules survive a reboot. ufw and firewalld persist on their own; plain iptables "
    "rules do not.":
        "Vérifiez que les règles survivent à un redémarrage. ufw et firewalld persistent d'eux-"
        "mêmes ; de simples règles iptables non.",

    "Firewall (UFW) is active": "Le pare-feu (UFW) est actif",
    "UFW firewall is enabled and active.": "Le pare-feu UFW est activé et actif.",
    "Keep the firewall enabled and review rules regularly.":
        "Gardez le pare-feu activé et revoyez régulièrement les règles.",
    "Firewall (iptables) has rules configured": "Le pare-feu (iptables) a des règles configurées",
    "iptables rules are in place.": "Des règles iptables sont en place.",
    "Review iptables rules periodically.": "Revoyez périodiquement les règles iptables.",
    "Firewall (nftables) has rules configured": "Le pare-feu (nftables) a des règles configurées",
    "nftables rules are in place.": "Des règles nftables sont en place.",
    "Review nftables rules periodically.": "Revoyez périodiquement les règles nftables.",
    "Firewall (PF) is enabled": "Le pare-feu (PF) est activé",
    "macOS Packet Filter firewall is active.": "Le pare-feu Packet Filter de macOS est actif.",
    "Keep the firewall enabled.": "Gardez le pare-feu activé.",
    "macOS firewall does not appear to be enabled.":
        "Le pare-feu macOS ne semble pas être activé.",
    "Enable the macOS firewall in System Settings > Network > Firewall.":
        "Activez le pare-feu macOS dans Réglages Système > Réseau > Pare-feu.",
    "Turn the application firewall on, either in System Settings or from the command line.":
        "Activez le pare-feu applicatif, depuis les Réglages Système ou depuis la ligne de "
        "commande.",
    "Turn on stealth mode as well if this machine has no reason to answer pings from the local "
    "network.":
        "Activez aussi le mode furtif si cette machine n'a aucune raison de répondre aux pings du "
        "réseau local.",

    "High number of established connections": "Nombre élevé de connexions établies",
    "{} active connections detected.": "{} connexions actives détectées.",
    "Investigate if the connection count is unexpectedly high.":
        "Enquêtez si le nombre de connexions est anormalement élevé.",
    "Group the connections by remote address. A browser or a sync client explains hundreds of "
    "them; one unknown process holding a dozen connections to a single address does not.":
        "Groupez les connexions par adresse distante. Un navigateur ou un client de "
        "synchronisation en explique des centaines ; un processus inconnu tenant une douzaine de "
        "connexions vers une seule adresse, non.",
    "Match the busiest ones back to a process.":
        "Rattachez les plus actives à un processus.",

    "Network interfaces inventory": "Inventaire des interfaces réseau",
    "{} network interface(s) detected.": "{} interface(s) réseau détectée(s).",
    "Review network interfaces for unauthorized adapters.":
        "Passez en revue les interfaces réseau à la recherche d'adaptateurs non autorisés.",
}


# -- auth ------------------------------------------------------------------

AUTH = {
    "Recent login activity": "Activité de connexion récente",
    "Last {} login sessions recorded.": "{} dernières sessions de connexion enregistrées.",
    "Monitor login activity for unauthorized access.":
        "Surveillez l'activité de connexion à la recherche d'accès non autorisés.",

    "Non-root users with UID 0 detected":
        "Utilisateurs autres que root avec l'UID 0 détectés",
    "Found {} user(s) with UID 0 besides root: {}":
        "{} utilisateur(s) ont l'UID 0 en plus de root : {}",
    "Only root should have UID 0. Remove or reassign UID for these accounts.":
        "Seul root devrait avoir l'UID 0. Supprimez ces comptes ou réattribuez-leur un UID.",
    "Confirm you did not create the account yourself. A second UID 0 account is occasionally "
    "deliberate and always worth knowing about.":
        "Confirmez que vous n'avez pas créé le compte vous-même. Un second compte en UID 0 est "
        "parfois délibéré et toujours bon à savoir.",
    "If it is not yours, look at what it owns and whether it has an SSH key, before you remove "
    "it.":
        "S'il n'est pas de vous, regardez ce qu'il possède et s'il a une clé SSH, avant de le "
        "supprimer.",
    "Give it an ordinary UID, or delete it outright.":
        "Donnez-lui un UID ordinaire, ou supprimez-le purement et simplement.",

    "Accounts without passwords detected": "Comptes sans mot de passe détectés",
    "Found {} account(s) with empty passwords: {}":
        "{} compte(s) ont un mot de passe vide : {}",
    "Set a password on each account, or lock the ones nobody uses.":
        "Définissez un mot de passe sur chaque compte, ou verrouillez ceux dont personne ne se "
        "sert.",
    "Set a password on each account listed, or lock it if nobody uses it.":
        "Définissez un mot de passe sur chaque compte listé, ou verrouillez-le si personne ne s'en "
        "sert.",
    "Locking blocks the password but not an SSH key, so check authorized_keys for the same "
    "account.":
        "Le verrouillage bloque le mot de passe mais pas une clé SSH : vérifiez authorized_keys "
        "pour le même compte.",
    "Confirm the password field is no longer empty afterwards.":
        "Vérifiez ensuite que le champ du mot de passe n'est plus vide.",
    "Windows does not require a password for {} enabled account(s): {}":
        "Windows n'exige pas de mot de passe pour {} compte(s) actif(s) : {}",
    "Set a password on each account, or disable the ones nobody uses.":
        "Définissez un mot de passe sur chaque compte, ou désactivez ceux dont personne ne se "
        "sert.",
    "Set a password, or disable the account if nobody uses it.":
        "Définissez un mot de passe, ou désactivez le compte si personne ne s'en sert.",
    "Check whether the account is in Administrators, which decides how bad this is.":
        "Vérifiez si le compte appartient au groupe Administrateurs, ce qui décide de la gravité.",
    "Windows blocks blank passwords over the network by default but not at the keyboard, so this "
    "matters for anyone who can reach the machine physically.":
        "Windows bloque par défaut les mots de passe vides sur le réseau mais pas au clavier : "
        "cela compte donc pour quiconque peut atteindre physiquement la machine.",

    "Guest account is enabled": "Le compte invité est activé",
    "The built-in guest account ({}) can log in.":
        "Le compte invité intégré ({}) peut se connecter.",
    "Disable the guest account.": "Désactivez le compte invité.",
    "Disable the account. It exists on every Windows and is meant to stay off.":
        "Désactivez le compte. Il existe sur tous les Windows et est censé rester désactivé.",
    "The command below finds it by SID rather than by name, since it is called Invité or Gast "
    "depending on the language of the install.":
        "La commande ci-dessous le trouve par son SID plutôt que par son nom, puisqu'il s'appelle "
        "Guest ou Gast selon la langue de l'installation.",

    "Local administrators inventory": "Inventaire des administrateurs locaux",
    "{} account(s) or group(s) hold local administrator rights.":
        "{} compte(s) ou groupe(s) détiennent les droits d'administrateur local.",
    "Every entry here can take the machine over. Remove the ones that don't need to be there.":
        "Chaque entrée ici peut prendre la machine. Retirez celles qui n'ont pas lieu d'y être.",
    "Read the list and remove anyone who does not need to take the machine over.":
        "Lisez la liste et retirez quiconque n'a pas besoin de pouvoir prendre la machine.",
    "A group in this list matters more than an account: everyone in that group is an "
    "administrator too.":
        "Un groupe dans cette liste compte davantage qu'un compte : tous ses membres sont eux "
        "aussi administrateurs.",

    "SSH authorized keys found": "Clés SSH autorisées trouvées",
    "{} user(s) have SSH authorized_keys configured.":
        "{} utilisateur(s) ont un fichier authorized_keys SSH configuré.",
    "Review authorized SSH keys periodically. Remove unused keys.":
        "Revoyez périodiquement les clés SSH autorisées. Retirez celles qui ne servent plus.",
    "Read each authorized_keys file and check you recognise the comment at the end of every "
    "line. That comment is usually user@machine and is the only clue to whose key it is.":
        "Lisez chaque fichier authorized_keys et vérifiez que vous reconnaissez le commentaire en "
        "fin de chaque ligne. Ce commentaire est en général utilisateur@machine et c'est le seul "
        "indice de l'identité du propriétaire de la clé.",
    "Remove the ones you cannot account for. A key you do not recognise is a login you do not "
    "control.":
        "Retirez celles dont vous ne pouvez pas rendre compte. Une clé que vous ne reconnaissez "
        "pas est un accès que vous ne contrôlez pas.",
    "Tighten the permissions while you are in there: sshd refuses to use a key file that is "
    "group or world writable, and silently.":
        "Resserrez les permissions tant que vous y êtes : sshd refuse d'utiliser un fichier de "
        "clés inscriptible par le groupe ou par tous, et il le fait en silence.",

    "Administrative SSH keys are configured": "Des clés SSH administratives sont configurées",
    "{} grants SSH access with administrative rights.":
        "{} accorde un accès SSH avec des droits d'administration.",
    "Log in as a regular user and elevate afterwards, rather than authenticating straight into "
    "an administrative account.":
        "Connectez-vous en utilisateur ordinaire puis élevez vos privilèges, plutôt que de vous "
        "authentifier directement sur un compte d'administration.",
    "Prefer logging in as an ordinary user and elevating with sudo, which leaves a trace of who "
    "did what. A direct root login leaves none.":
        "Préférez vous connecter en utilisateur ordinaire et élever avec sudo, ce qui laisse une "
        "trace de qui a fait quoi. Une connexion root directe n'en laisse aucune.",
    "Turn off root SSH login in sshd_config.":
        "Désactivez la connexion SSH de root dans sshd_config.",
    "Test the change from a second session before you close the one you are using. A broken sshd "
    "config plus a closed session is a trip to the console.":
        "Testez la modification depuis une seconde session avant de fermer celle que vous "
        "utilisez. Une config sshd cassée plus une session fermée, c'est un déplacement jusqu'à "
        "la console.",
    "Remove the keys from administrators_authorized_keys that you cannot account for.":
        "Retirez d'administrators_authorized_keys les clés dont vous ne pouvez pas rendre compte.",
    "That file grants SSH access with administrative rights to anyone holding the matching key, "
    "and it applies to every administrator account at once.":
        "Ce fichier accorde un accès SSH avec droits d'administration à quiconque détient la clé "
        "correspondante, et il s'applique à tous les comptes administrateurs à la fois.",
    "Prefer connecting as an ordinary account and elevating afterwards.":
        "Préférez vous connecter avec un compte ordinaire et élever ensuite.",

    "High number of failed login attempts": "Nombre élevé de tentatives de connexion échouées",
    "{} failed login attempts detected. Possible brute-force attack.":
        "{} tentatives de connexion échouées détectées. Attaque par force brute possible.",
    "Failed login attempts detected": "Tentatives de connexion échouées détectées",
    "{} failed login attempts detected.": "{} tentatives de connexion échouées détectées.",
    "Look at where they came from. A handful of addresses trying thousands of times is the "
    "internet; one address trying five times is somebody who forgot a password.":
        "Regardez d'où elles venaient. Une poignée d'adresses essayant des milliers de fois, "
        "c'est Internet ; une adresse essayant cinq fois, c'est quelqu'un qui a oublié un mot de "
        "passe.",
    "Check none of them succeeded, which is the question that actually matters.":
        "Vérifiez qu'aucune n'a réussi, ce qui est la question qui compte réellement.",
    "Put something in front of SSH that rate-limits: fail2ban is two commands away. Better "
    "still, turn off password authentication entirely and use keys.":
        "Mettez devant SSH quelque chose qui limite le débit : fail2ban est à deux commandes. "
        "Mieux encore, désactivez complètement l'authentification par mot de passe et utilisez "
        "des clés.",
    "Look at where they came from. The 4625 events carry the source address and the account that "
    "was tried.":
        "Regardez d'où elles venaient. Les événements 4625 portent l'adresse source et le compte "
        "qui a été essayé.",
    "Set an account lockout threshold, so guessing stops being free.":
        "Définissez un seuil de verrouillage de compte, pour que deviner cesse d'être gratuit.",
    "If they are arriving over RDP or SMB from outside, restrict those at the firewall rather "
    "than hoping the lockout holds.":
        "Si elles arrivent par RDP ou SMB depuis l'extérieur, restreignez-les au pare-feu plutôt "
        "que d'espérer que le verrouillage tienne.",
    "At this volume it is more likely a wrong password than an attack, but check where the "
    "attempts came from before deciding that.":
        "À ce volume, c'est plus probablement un mot de passe erroné qu'une attaque, mais "
        "vérifiez d'où venaient les tentatives avant de trancher.",
    "If they came from outside the network, treat the count as a floor rather than a total: log "
    "rotation hides the rest.":
        "Si elles venaient de l'extérieur du réseau, prenez ce compte pour un plancher et non "
        "pour un total : la rotation des journaux cache le reste.",

    "NOPASSWD sudo rules detected": "Règles sudo NOPASSWD détectées",
    "Found {} sudo rule(s) that do not require a password.":
        "{} règle(s) sudo n'exigent pas de mot de passe.",
    "Require password authentication for sudo where possible.":
        "Exigez une authentification par mot de passe pour sudo là où c'est possible.",
    "Read each rule. NOPASSWD: ALL is a root shell for that user with no password in the way, "
    "which makes their session as valuable as root's.":
        "Lisez chaque règle. NOPASSWD: ALL est un shell root pour cet utilisateur sans mot de "
        "passe en travers, ce qui rend sa session aussi précieuse que celle de root.",
    "Narrow each rule to the specific commands that genuinely need it, or drop it.":
        "Restreignez chaque règle aux commandes précises qui en ont réellement besoin, ou "
        "supprimez-la.",
    "Edit through visudo and validate before saving. A syntax error in sudoers locks everyone "
    "out of sudo, including you.":
        "Éditez via visudo et validez avant d'enregistrer. Une erreur de syntaxe dans sudoers "
        "prive tout le monde de sudo, vous compris.",

    "Remote Desktop accepts connections before authentication":
        "Le Bureau à distance accepte des connexions avant authentification",
    "RDP is enabled with Network Level Authentication turned off, so a session starts before "
    "anyone proves who they are.":
        "RDP est activé avec l'authentification au niveau du réseau désactivée : une session "
        "démarre avant que quiconque ait prouvé qui il est.",
    "Require Network Level Authentication, then restart the Remote Desktop service.":
        "Exigez l'authentification au niveau du réseau, puis redémarrez le service Bureau à "
        "distance.",
    "Turn Network Level Authentication back on. Without it, a session is set up before anyone "
    "proves who they are, which is what made BlueKeep reachable.":
        "Réactivez l'authentification au niveau du réseau. Sans elle, une session est établie "
        "avant que quiconque ait prouvé qui il est, et c'est ce qui rendait BlueKeep atteignable.",
    "Restart the Remote Desktop service, or reboot, for it to take effect.":
        "Redémarrez le service Bureau à distance, ou la machine, pour que cela prenne effet.",
    "Check that every client that connects supports NLA. Anything modern does.":
        "Vérifiez que tous les clients qui se connectent gèrent NLA. Tout ce qui est moderne le "
        "gère.",

    "Weak password policy detected": "Politique de mot de passe faible détectée",
    "The local account policy leaves passwords easier to guess than it should.":
        "La politique des comptes locaux laisse les mots de passe plus faciles à deviner qu'ils "
        "ne devraient l'être.",
    "Raise the minimum password length and set a lockout threshold.":
        "Relevez la longueur minimale des mots de passe et définissez un seuil de verrouillage.",
    "Raise the minimum length. Length is what makes a password hard to guess; complexity rules "
    "mostly produce Password1!.":
        "Relevez la longueur minimale. C'est la longueur qui rend un mot de passe difficile à "
        "deviner ; les règles de complexité produisent surtout Password1!.",
    "Set a lockout threshold so an attacker gets a handful of attempts rather than unlimited "
    "ones.":
        "Définissez un seuil de verrouillage pour qu'un attaquant ait droit à une poignée de "
        "tentatives plutôt qu'à un nombre illimité.",
    "Existing passwords keep working. The policy only applies the next time somebody sets one.":
        "Les mots de passe existants continuent de fonctionner. La politique ne s'applique qu'à "
        "la prochaine fois que quelqu'un en définit un.",
    "Password policy in /etc/login.defs has potential weaknesses.":
        "La politique de mot de passe dans /etc/login.defs présente des faiblesses possibles.",
    "Raise the minimum length, and set an expiry that is a number rather than 99999.":
        "Relevez la longueur minimale, et définissez une expiration qui soit un nombre plutôt que "
        "99999.",
    "Set the values in /etc/login.defs. They apply to accounts created from now on.":
        "Définissez les valeurs dans /etc/login.defs. Elles s'appliquent aux comptes créés à "
        "partir de maintenant.",
    "PASS_MIN_LEN in login.defs is advisory on most distributions: the number that actually gets "
    "enforced comes from pam_pwquality, so set it there too.":
        "PASS_MIN_LEN dans login.defs est indicatif sur la plupart des distributions : le nombre "
        "réellement appliqué vient de pam_pwquality, définissez-le donc là aussi.",
    "Existing passwords are unaffected. Ask people to change them, or set an expiry on the "
    "accounts that matter.":
        "Les mots de passe existants ne sont pas touchés. Demandez aux gens de les changer, ou "
        "définissez une expiration sur les comptes qui comptent.",

    "SSH allows root to log in with a password":
        "SSH autorise root à se connecter avec un mot de passe",
    "SSH allows root to log in": "SSH autorise root à se connecter",
    "PermitRootLogin is yes, and PasswordAuthentication is yes with it. Anyone who can reach "
    "this port can try to guess the root password, from anywhere, forever.":
        "PermitRootLogin vaut yes, et PasswordAuthentication vaut yes avec lui. Quiconque atteint "
        "ce port peut tenter de deviner le mot de passe de root, depuis n'importe où, "
        "indéfiniment.",
    "PermitRootLogin is yes. The most valuable account on the machine can be authenticated to "
    "directly.":
        "PermitRootLogin vaut yes. Le compte le plus précieux de la machine peut être authentifié "
        "directement.",
    "Log in as an ordinary user and elevate afterwards.":
        "Connectez-vous en utilisateur ordinaire et élevez vos privilèges ensuite.",
    "Turn root login off. Log in as yourself and use sudo, which also leaves a record of who did "
    "what; a direct root login leaves none.":
        "Désactivez la connexion de root. Connectez-vous sous votre identité et utilisez sudo, ce "
        "qui laisse aussi une trace de qui a fait quoi ; une connexion root directe n'en laisse "
        "aucune.",
    "If something automated logs in as root, give it a key and prohibit-password rather than a "
    "password. That is what prohibit-password is for.":
        "Si quelque chose d'automatisé se connecte en root, donnez-lui une clé et "
        "prohibit-password plutôt qu'un mot de passe. C'est à cela que sert prohibit-password.",
    "Test the change from a second session before you close the one you are in. A broken sshd "
    "config plus a closed session is a trip to the console.":
        "Testez la modification depuis une seconde session avant de fermer celle où vous êtes. "
        "Une config sshd cassée plus une session fermée, c'est un déplacement jusqu'à la console.",

    "SSH accepts accounts with an empty password":
        "SSH accepte des comptes sans mot de passe",
    "PermitEmptyPasswords is yes. Any account on this machine whose password field is empty can "
    "be logged into over the network with no secret at all.":
        "PermitEmptyPasswords vaut yes. Tout compte de cette machine dont le champ de mot de "
        "passe est vide peut être ouvert depuis le réseau sans aucun secret.",
    "Turn it off, then find out which accounts have no password.":
        "Désactivez-le, puis cherchez quels comptes n'ont pas de mot de passe.",
    "Turn the setting off first. It takes one line and it closes the door.":
        "Désactivez d'abord le réglage. Cela tient en une ligne et cela ferme la porte.",
    "Then find the accounts it applied to. A service account created without a password is the "
    "usual way this becomes a way in.":
        "Trouvez ensuite les comptes auxquels il s'appliquait. Un compte de service créé sans mot "
        "de passe est la façon habituelle dont ceci devient un moyen d'entrer.",
    "This setting has no legitimate use on a machine anything can reach.":
        "Ce réglage n'a aucun usage légitime sur une machine que quoi que ce soit peut atteindre.",

    "SSH accepts passwords": "SSH accepte les mots de passe",
    "PasswordAuthentication is yes, so every account on this machine is reachable by guessing. "
    "Keys are not guessable and this is the setting that makes the difference between the two.":
        "PasswordAuthentication vaut yes : tous les comptes de cette machine sont atteignables en "
        "devinant. Une clé ne se devine pas, et c'est ce réglage qui fait la différence entre les "
        "deux.",
    "Move to keys, then turn password authentication off.":
        "Passez aux clés, puis désactivez l'authentification par mot de passe.",
    "Get your key onto the machine first, and confirm it works, before you turn anything off.":
        "Mettez d'abord votre clé sur la machine, et vérifiez qu'elle fonctionne, avant de "
        "désactiver quoi que ce soit.",
    "Then set PasswordAuthentication no. Until you do, every account is one weak password away "
    "from a login, and the attempts do not stop.":
        "Mettez ensuite PasswordAuthentication no. Tant que ce n'est pas fait, chaque compte est "
        "à un mot de passe faible d'une connexion, et les tentatives ne s'arrêtent pas.",
    "If you cannot move to keys, at least put something in front of the attempts: fail2ban, or a "
    "firewall rule that limits who can reach the port at all.":
        "Si vous ne pouvez pas passer aux clés, mettez au moins quelque chose devant les "
        "tentatives : fail2ban, ou une règle de pare-feu qui limite qui peut seulement atteindre "
        "le port.",

    "SSH offers obsolete ciphers or MACs": "SSH propose des chiffrements ou des MAC obsolètes",
    "{} algorithm(s) in the daemon's configuration are ones modern OpenSSH does not enable on "
    "its own: CBC modes, MD5 or truncated MACs, or SHA-1 key exchange. They are present because "
    "they were written in.":
        "{} algorithme(s) dans la configuration du démon sont de ceux qu'un OpenSSH moderne "
        "n'active pas de lui-même : modes CBC, MAC en MD5 ou tronqués, ou échange de clés en "
        "SHA-1. Ils sont là parce qu'ils y ont été écrits.",
    "Delete the lines that name them and let OpenSSH choose.":
        "Supprimez les lignes qui les nomment et laissez OpenSSH choisir.",
    "These are not the defaults. Something added them, usually to talk to one old client, and "
    "they have stayed since.":
        "Ce ne sont pas les valeurs par défaut. Quelque chose les a ajoutés, en général pour "
        "parler à un vieux client, et ils sont restés depuis.",
    "The best fix is to delete the Ciphers, MACs and KexAlgorithms lines entirely. OpenSSH's own "
    "defaults are current and move with the version.":
        "Le meilleur correctif est de supprimer entièrement les lignes Ciphers, MACs et "
        "KexAlgorithms. Les valeurs par défaut d'OpenSSH sont à jour et suivent la version.",
    "If one old client really does need one of them, add it back with a Match block for that "
    "client rather than for everyone.":
        "Si un vieux client en a vraiment besoin, remettez-le avec un bloc Match pour ce "
        "client-là plutôt que pour tout le monde.",

    "SSH settings that each remove a barrier":
        "Réglages SSH qui suppriment chacun une barrière",
    "{} setting(s) are not the way in on their own, and each of them takes away something that "
    "was standing in the way.":
        "{} réglage(s) ne sont pas le moyen d'entrer à eux seuls, et chacun d'eux retire quelque "
        "chose qui faisait obstacle.",
    "Read each one below and decide whether anything on this machine needs it.":
        "Lisez chacun ci-dessous et décidez si quoi que ce soit sur cette machine en a besoin.",
    "None of these is an open door. Each is a lock that has been left off, and they matter in "
    "combination with something else.":
        "Aucun n'est une porte ouverte. Chacun est un verrou qu'on a laissé de côté, et ils "
        "comptent en combinaison avec autre chose.",
    "Take them one at a time and ask what on this machine needs the setting. Most of the time "
    "the answer is nothing and it was copied in from somewhere.":
        "Prenez-les un par un et demandez ce qui, sur cette machine, a besoin du réglage. La "
        "plupart du temps la réponse est rien, et il a été recopié de quelque part.",
    "The evidence below names each setting, its value, and what it gives away.":
        "Les éléments ci-dessous nomment chaque réglage, sa valeur, et ce qu'il concède.",

    "SSH configuration was read from the file, not from the daemon":
        "La configuration SSH a été lue depuis le fichier, pas depuis le démon",
    "The findings above come from {} rather than from `sshd -T`, which needs root. Include "
    "directives were followed and Match blocks were not read, but the compiled-in defaults were "
    "not filled in, so a setting the file does not mention was not checked.":
        "Les constats ci-dessus viennent de {} plutôt que de `sshd -T`, qui demande root. Les "
        "directives Include ont été suivies et les blocs Match n'ont pas été lus, mais les "
        "valeurs par défaut compilées n'ont pas été renseignées : un réglage que le fichier ne "
        "mentionne pas n'a donc pas été vérifié.",
    "Re-run elevated to see the configuration the daemon will actually use.":
        "Relancez avec les privilèges pour voir la configuration que le démon utilisera "
        "réellement.",
    "The difference is not academic. PasswordAuthentication defaults to yes, so a file that does "
    "not mention it and a file that turns it off read the same from here and behave the opposite "
    "way.":
        "La différence n'est pas théorique. PasswordAuthentication vaut yes par défaut : un "
        "fichier qui ne le mentionne pas et un fichier qui le désactive se lisent pareil d'ici et "
        "se comportent à l'opposé.",
    "`sshd -T` prints the configuration the daemon will use, with the defaults filled in and the "
    "includes followed. It needs to read the host keys, which is why it needs root.":
        "`sshd -T` affiche la configuration que le démon utilisera, avec les valeurs par défaut "
        "renseignées et les includes suivis. Il doit lire les clés d'hôte, et c'est pour cela "
        "qu'il demande root.",

    "Cannot read /etc/passwd": "Impossible de lire /etc/passwd",
    "Insufficient permissions to read /etc/passwd.":
        "Permissions insuffisantes pour lire /etc/passwd.",
    "Run SysAudit with elevated privileges.": "Lancez SysAudit avec des privilèges élevés.",
    "The account list was not readable, so nothing here was checked. Re-run elevated.":
        "La liste des comptes n'était pas lisible : rien ici n'a été vérifié. Relancez avec les "
        "privilèges.",
    "Cannot read /etc/shadow": "Impossible de lire /etc/shadow",
    "Insufficient permissions to read /etc/shadow.":
        "Permissions insuffisantes pour lire /etc/shadow.",
    "Run SysAudit with sudo to check for passwordless accounts.":
        "Lancez SysAudit avec sudo pour vérifier les comptes sans mot de passe.",
    "Password hashes are root-only by design, so this check needs sudo to say anything at all.":
        "Les empreintes de mots de passe sont réservées à root par conception : ce contrôle a "
        "besoin de sudo pour dire quoi que ce soit.",

    "Cannot read the sudo rules": "Impossible de lire les règles sudo",
    "Neither /etc/sudoers nor anything in /etc/sudoers.d was readable, so this machine's sudo "
    "rules were not checked. No NOPASSWD rule was found because none was looked at.":
        "Ni /etc/sudoers ni rien dans /etc/sudoers.d n'était lisible : les règles sudo de cette "
        "machine n'ont pas été vérifiées. Aucune règle NOPASSWD n'a été trouvée parce qu'aucune "
        "n'a été regardée.",
    "Re-run elevated. This check says nothing at all without it.":
        "Relancez avec les privilèges. Sans eux, ce contrôle ne dit rien du tout.",
    "sudoers is mode 440 and owned by root, which is correct and which is why this check needs "
    "root to say anything.":
        "sudoers est en 440 et appartient à root, ce qui est correct et ce qui explique que ce "
        "contrôle ait besoin de root pour dire quoi que ce soit.",
    "The rule worth finding is NOPASSWD: ALL, which is a root shell for that user with no "
    "password in the way.":
        "La règle qui mérite d'être trouvée est NOPASSWD: ALL, qui est un shell root pour cet "
        "utilisateur sans mot de passe en travers.",

    "Cannot read the password policy": "Impossible de lire la politique de mot de passe",
    "{} was not readable, so the minimum length and the expiry this machine asks for were not "
    "checked.":
        "{} n'était pas lisible : la longueur minimale et l'expiration exigées par cette machine "
        "n'ont pas été vérifiées.",
    "Read it yourself, and remember pam_pwquality is the half that is enforced.":
        "Lisez-la vous-même, et rappelez-vous que pam_pwquality est la moitié qui est réellement "
        "appliquée.",
    "Nothing was compared against anything here. Read this as unknown rather than as a policy "
    "that passed.":
        "Rien n'a été comparé à rien ici. Lisez ceci comme une inconnue et non comme une "
        "politique qui aurait réussi.",
    "PASS_MIN_LEN in login.defs is advisory on most distributions: the number that actually gets "
    "enforced comes from pam_pwquality.":
        "PASS_MIN_LEN dans login.defs est indicatif sur la plupart des distributions : le nombre "
        "réellement appliqué vient de pam_pwquality.",

    "Cannot read authentication logs": "Impossible de lire les journaux d'authentification",
    "The Windows security event log could not be read, so failed logons were not counted.":
        "Le journal des événements de sécurité Windows n'a pas pu être lu : les connexions "
        "échouées n'ont pas été comptées.",
    "Reading the security event log needs administrator rights, so failed logons were not "
    "counted rather than counted as zero.":
        "Lire le journal des événements de sécurité demande des droits d'administrateur : les "
        "connexions échouées n'ont pas été comptées, plutôt que comptées à zéro.",
    "Re-run from an elevated PowerShell.":
        "Relancez depuis un PowerShell exécuté en tant qu'administrateur.",
    "Insufficient permissions to read /var/log/auth.log or lastb.":
        "Permissions insuffisantes pour lire /var/log/auth.log ou lastb.",
    "Run SysAudit with sudo to check failed login attempts.":
        "Lancez SysAudit avec sudo pour vérifier les tentatives de connexion échouées.",
    "The authentication log is root-only, so failed logins were not counted rather than counted "
    "as zero.":
        "Le journal d'authentification est réservé à root : les connexions échouées n'ont pas été "
        "comptées, plutôt que comptées à zéro.",
}


# -- system ----------------------------------------------------------------

SYSTEM = {
    "System information": "Informations système",
    "OS: {}, Kernel: {}": "OS : {}, noyau : {}",
    "Keep your system and kernel up to date.":
        "Tenez votre système et votre noyau à jour.",

    "Running services inventory": "Inventaire des services en cours d'exécution",
    "{} services currently running.": "{} services en cours d'exécution.",
    "Review running services periodically.":
        "Revoyez périodiquement les services en cours d'exécution.",
    "Unable to list running services":
        "Impossible de lister les services en cours d'exécution",
    "Could not retrieve the list of running services.":
        "La liste des services en cours d'exécution n'a pas pu être récupérée.",
    "Ensure systemctl, launchctl or the Windows service database is accessible.":
        "Assurez-vous que systemctl, launchctl ou la base des services Windows est accessible.",
    "Nothing was inspected here, so treat the service list as unknown rather than empty.":
        "Rien n'a été inspecté ici : traitez la liste des services comme inconnue et non comme "
        "vide.",
    "Run the service manager by hand and see what it says.":
        "Lancez le gestionnaire de services à la main et voyez ce qu'il dit.",
    "If it needs privileges you did not have, re-run the audit elevated.":
        "S'il demande des privilèges dont vous ne disposiez pas, relancez l'audit avec les "
        "privilèges.",

    "Suspicious services detected": "Services suspects détectés",
    "Found {} potentially suspicious running service(s).":
        "{} service(s) en cours d'exécution potentiellement suspects.",
    "Investigate and disable unknown or suspicious services.":
        "Enquêtez et désactivez les services inconnus ou suspects.",
    "Read the service definition and note the binary it starts, before touching anything.":
        "Lisez la définition du service et notez le binaire qu'il démarre, avant de toucher à "
        "quoi que ce soit.",
    "Ask the package manager who owns that binary. A binary no package owns, running as a "
    "service, is the shape malware takes on a server.":
        "Demandez au gestionnaire de paquets qui possède ce binaire. Un binaire qu'aucun paquet "
        "ne possède, tournant en service, c'est la forme que prend un logiciel malveillant sur un "
        "serveur.",
    "Stop and disable the service, then look for whatever re-creates it: a scheduled job, "
    "another service, a startup entry.":
        "Arrêtez et désactivez le service, puis cherchez ce qui le recrée : une tâche planifiée, "
        "un autre service, une entrée de démarrage.",

    "Suspicious cron entries detected": "Entrées cron suspectes détectées",
    "Found {} cron entry(ies) with suspicious commands.":
        "{} entrée(s) cron avec des commandes suspectes.",
    "Review and remove unauthorized cron jobs.":
        "Passez en revue et supprimez les tâches cron non autorisées.",
    "Open the file named in the evidence below and read the whole line, not just the part that "
    "matched.":
        "Ouvrez le fichier nommé dans les éléments ci-dessous et lisez la ligne entière, pas "
        "seulement la partie qui a correspondu.",
    "If you did not write it, remove it.": "Si ce n'est pas vous qui l'avez écrite, supprimez-la.",
    "Check the other cron locations as well. A planted entry usually has a twin somewhere that "
    "puts it back.":
        "Vérifiez aussi les autres emplacements cron. Une entrée déposée a en général un jumeau "
        "quelque part qui la remet.",
    "Cron jobs inventory": "Inventaire des tâches cron",
    "{} cron entries found across system and user crontabs.":
        "{} entrées cron trouvées entre les crontabs système et utilisateurs.",
    "Regularly audit cron jobs for unauthorized tasks.":
        "Auditez régulièrement les tâches cron à la recherche de tâches non autorisées.",

    "Suspicious scheduled tasks detected": "Tâches planifiées suspectes détectées",
    "Found {} scheduled task(s) running commands worth a second look.":
        "{} tâche(s) planifiée(s) exécutent des commandes qui méritent un second regard.",
    "Review each task in Task Scheduler and remove the ones you did not create.":
        "Passez chaque tâche en revue dans le Planificateur de tâches et supprimez celles que "
        "vous n'avez pas créées.",
    "Look at the task's actions in full. The command line in the evidence is what it runs at "
    "every trigger.":
        "Regardez les actions de la tâche dans leur intégralité. La ligne de commande dans les "
        "éléments est ce qu'elle exécute à chaque déclenchement.",
    "Check who registered it and when. A task with no author, or one created around a date you "
    "don't recognise, is worth pulling on.":
        "Vérifiez qui l'a enregistrée et quand. Une tâche sans auteur, ou créée autour d'une date "
        "que vous ne reconnaissez pas, mérite qu'on tire le fil.",
    "Delete the ones you did not create, then look for a second task or service that would "
    "recreate them.":
        "Supprimez celles que vous n'avez pas créées, puis cherchez une seconde tâche ou un "
        "service qui les recréerait.",
    "Scheduled tasks inventory": "Inventaire des tâches planifiées",
    "{} enabled scheduled task(s) registered on this machine.":
        "{} tâche(s) planifiée(s) activées enregistrées sur cette machine.",
    "Regularly audit scheduled tasks for unauthorized entries.":
        "Auditez régulièrement les tâches planifiées à la recherche d'entrées non autorisées.",

    "The search for setuid binaries did not finish":
        "La recherche de binaires setuid n'est pas allée au bout",
    "The walk over /usr, /bin and /sbin was stopped at its timeout, so this machine's setuid "
    "binaries were not checked. Treat that as unknown rather than as clean.":
        "Le parcours de /usr, /bin et /sbin a été arrêté à l'expiration de son délai : les "
        "binaires setuid de cette machine n'ont pas été vérifiés. Traitez cela comme une inconnue "
        "et non comme un résultat propre.",
    "The timeout is there so one slow filesystem cannot hold up the whole audit. A network mount "
    "or a filesystem with a great many small files is the usual reason it is reached.":
        "Le délai est là pour qu'un système de fichiers lent ne retienne pas tout l'audit. Un "
        "montage réseau ou un système de fichiers avec un très grand nombre de petits fichiers "
        "est la raison habituelle pour laquelle il est atteint.",
    "The command below is the same search without a clock on it.":
        "La commande ci-dessous est la même recherche, sans chronomètre.",
    "Anything it prints that is not a binary your distribution ships is the part worth reading.":
        "Tout ce qu'elle affiche et qui n'est pas un binaire livré par votre distribution est la "
        "partie qui mérite d'être lue.",

    "Non-standard SUID binaries found": "Binaires SUID non standard trouvés",
    "Found {} SUID binary(ies) outside the known whitelist.":
        "{} binaire(s) SUID hors de la liste blanche connue.",
    "Find out which of these a package owns, and take the SUID bit off the rest.":
        "Cherchez lesquels appartiennent à un paquet, et retirez le bit SUID des autres.",
    "For each binary, ask the package manager whether it owns it. A SUID binary that came from a "
    "package is usually meant to be there.":
        "Pour chaque binaire, demandez au gestionnaire de paquets s'il le possède. Un binaire "
        "SUID venu d'un paquet a en général lieu d'être là.",
    "For anything unowned, or owned by something you did not install on purpose, remove the SUID "
    "bit and see whether anything breaks.":
        "Pour tout ce qui n'appartient à personne, ou à quelque chose que vous n'avez pas "
        "installé exprès, retirez le bit SUID et voyez si quelque chose casse.",
    "A SUID binary in /tmp, /home or /var is not a packaging quirk. Treat it as a backdoor and "
    "look at when it appeared.":
        "Un binaire SUID dans /tmp, /home ou /var n'est pas une bizarrerie d'empaquetage. "
        "Traitez-le comme une porte dérobée et regardez quand il est apparu.",

    "Services registered with an unquoted path":
        "Services enregistrés avec un chemin non entre guillemets",
    "{} service(s) have a space in an unquoted executable path.":
        "{} service(s) ont une espace dans un chemin d'exécutable non entre guillemets.",
    "Quote the ImagePath of each service, or move the binary somewhere without spaces.":
        "Mettez l'ImagePath de chaque service entre guillemets, ou déplacez le binaire quelque "
        "part sans espaces.",
    "Confirm the path in the evidence really does contain a space and no quotes.":
        "Confirmez que le chemin dans les éléments contient bien une espace et pas de guillemets.",
    "Quote it. Note the space after binPath= in the command below: sc.exe requires it and fails "
    "oddly without it.":
        "Mettez-le entre guillemets. Notez l'espace après binPath= dans la commande ci-dessous : "
        "sc.exe l'exige et échoue bizarrement sans elle.",
    "Restart the service and check it still starts.":
        "Redémarrez le service et vérifiez qu'il démarre toujours.",

    "User Account Control is disabled": "Le contrôle de compte d'utilisateur est désactivé",
    "UAC is turned off, so any process started by an administrator runs elevated without asking.":
        "L'UAC est désactivé : tout processus lancé par un administrateur s'exécute avec les "
        "privilèges élevés sans rien demander.",
    "Turn UAC back on, and reboot for it to take effect.":
        "Réactivez l'UAC, et redémarrez pour que cela prenne effet.",
    "Set EnableLUA back to 1.": "Remettez EnableLUA à 1.",
    "Reboot. This one only takes effect on restart, and until then the machine is still running "
    "without UAC.":
        "Redémarrez. Celui-ci ne prend effet qu'au redémarrage, et jusque-là la machine tourne "
        "toujours sans UAC.",
    "While you are there, set ConsentPromptBehaviorAdmin to 5 so administrators are actually "
    "prompted.":
        "Tant que vous y êtes, mettez ConsentPromptBehaviorAdmin à 5 pour que les administrateurs "
        "soient effectivement sollicités.",
    "Administrators elevate without a prompt":
        "Les administrateurs élèvent leurs privilèges sans invite",
    "UAC is on but set to elevate administrators silently, which removes the prompt malware has "
    "to get past.":
        "L'UAC est actif mais réglé pour élever les administrateurs en silence, ce qui supprime "
        "l'invite qu'un logiciel malveillant doit franchir.",
    "Set ConsentPromptBehaviorAdmin to 5 (prompt for consent on the secure desktop).":
        "Mettez ConsentPromptBehaviorAdmin à 5 (demander le consentement sur le bureau sécurisé).",
    "Set ConsentPromptBehaviorAdmin to 5: prompt for consent on the secure desktop.":
        "Mettez ConsentPromptBehaviorAdmin à 5 : demander le consentement sur le bureau sécurisé.",
    "Use 2 instead if you want a full credential prompt every time.":
        "Utilisez plutôt 2 si vous voulez une invite d'identifiants complète à chaque fois.",

    "AlwaysInstallElevated is enabled": "AlwaysInstallElevated est activé",
    "Any user on this machine can install an MSI package as SYSTEM.":
        "N'importe quel utilisateur de cette machine peut installer un paquet MSI en tant que "
        "SYSTEM.",
    "Turn it off in both hives, then look at what was installed while it was on.":
        "Désactivez-le dans les deux ruches, puis regardez ce qui a été installé pendant qu'il "
        "était actif.",
    "Set the value to 0 in both hives. Either one alone closes the hole, but leave neither "
    "behind.":
        "Mettez la valeur à 0 dans les deux ruches. L'une ou l'autre suffit à fermer le trou, "
        "mais n'en laissez aucune derrière.",
    "If a group policy sets it, fix it there, or it comes back at the next policy refresh.":
        "Si une stratégie de groupe la définit, corrigez-la là-bas, sinon elle revient au "
        "prochain rafraîchissement de stratégie.",
    "Assume anything installed from an MSI while this was on ran as SYSTEM, and look at what was "
    "installed.":
        "Supposez que tout ce qui a été installé depuis un MSI pendant que c'était actif s'est "
        "exécuté en SYSTEM, et regardez ce qui a été installé.",

    "Antivirus status unavailable": "État de l'antivirus indisponible",
    "Defender status could not be read. Registered products: {}.":
        "L'état de Defender n'a pas pu être lu. Produits enregistrés : {}.",
    "Defender status could not be read and no other antivirus is registered.":
        "L'état de Defender n'a pas pu être lu et aucun autre antivirus n'est enregistré.",
    "Defender reports its status to administrators only, so this may just be the privilege "
    "level.":
        "Defender ne rapporte son état qu'aux administrateurs : ce n'est peut-être que le niveau "
        "de privilège.",
    "Re-run elevated. If it still says nothing, check that the antivirus service is running at "
    "all.":
        "Relancez avec les privilèges. Si cela ne dit toujours rien, vérifiez que le service "
        "antivirus tourne seulement.",
    "Real-time protection is off": "La protection en temps réel est désactivée",
    "Microsoft Defender real-time protection is disabled. Another product is registered: {}.":
        "La protection en temps réel de Microsoft Defender est désactivée. Un autre produit est "
        "enregistré : {}.",
    "Microsoft Defender real-time protection is disabled and no other antivirus is registered.":
        "La protection en temps réel de Microsoft Defender est désactivée et aucun autre "
        "antivirus n'est enregistré.",
    "Turn real-time protection back on, or confirm the third-party product is actually running.":
        "Réactivez la protection en temps réel, ou confirmez que le produit tiers tourne "
        "réellement.",
    "If a third-party antivirus is meant to be running, confirm it actually is. Defender steps "
    "aside for a registered product, and a product that registered and then died leaves nothing "
    "watching.":
        "Si un antivirus tiers est censé tourner, confirmez qu'il tourne réellement. Defender "
        "s'efface devant un produit enregistré, et un produit qui s'est enregistré puis est mort "
        "ne laisse plus rien qui surveille.",
    "Otherwise turn real-time protection back on.":
        "Sinon, réactivez la protection en temps réel.",
    "If it switches itself off again, stop treating it as a setting: that is what malware does "
    "first.":
        "Si elle se redésactive toute seule, cessez de la traiter comme un réglage : c'est la "
        "première chose que fait un logiciel malveillant.",
    "Antivirus signatures are stale": "Les signatures de l'antivirus sont périmées",
    "Defender definitions are {} days old.":
        "Les définitions de Defender datent de {} jours.",
    "Update the definitions, then find out why they fell this far behind.":
        "Mettez les définitions à jour, puis cherchez pourquoi elles ont pris ce retard.",
    "Update the definitions by hand.": "Mettez les définitions à jour à la main.",
    "If they were that far behind, the update path is broken rather than slow. Check that "
    "Windows Update works at all.":
        "Avec un tel retard, le canal de mise à jour est cassé et non lent. Vérifiez que Windows "
        "Update fonctionne seulement.",

    "Disk encryption status unavailable": "État du chiffrement du disque indisponible",
    "Could not determine whether the system drive is encrypted.":
        "Impossible de déterminer si le disque système est chiffré.",
    "BitLocker only reports to administrators, so this is probably the privilege level rather "
    "than an answer.":
        "BitLocker ne rapporte qu'aux administrateurs : c'est probablement le niveau de privilège "
        "plutôt qu'une réponse.",
    "Re-run elevated, or check the drive by hand.":
        "Relancez avec les privilèges, ou vérifiez le disque à la main.",
    "System drive is not encrypted": "Le disque système n'est pas chiffré",
    "BitLocker protection is not active on {}.":
        "La protection BitLocker n'est pas active sur {}.",
    "Turn on BitLocker for the system drive, and store the recovery key somewhere safe.":
        "Activez BitLocker sur le disque système, et rangez la clé de récupération quelque part "
        "en sécurité.",
    "Turn BitLocker on for the system drive.": "Activez BitLocker sur le disque système.",
    "Save the recovery key somewhere that is not this machine. Without it, a firmware change can "
    "lock you out of your own disk.":
        "Enregistrez la clé de récupération ailleurs que sur cette machine. Sans elle, un "
        "changement de micrologiciel peut vous enfermer dehors de votre propre disque.",
    "Encryption runs in the background; the drive is only protected once it reports 100 percent.":
        "Le chiffrement s'exécute en arrière-plan ; le disque n'est protégé qu'une fois qu'il "
        "annonce 100 pour cent.",

    "All packages up to date": "Tous les paquets sont à jour",
    "No outdated packages were detected.": "Aucun paquet obsolète n'a été détecté.",
    "Package update state unknown": "État de mise à jour des paquets inconnu",
    "{} did not return anything, so installed packages could not be checked for updates.":
        "{} n'a rien renvoyé : les paquets installés n'ont pas pu être confrontés aux mises à "
        "jour disponibles.",
    "Check for updates with the package manager this system actually uses.":
        "Cherchez les mises à jour avec le gestionnaire de paquets que ce système utilise "
        "réellement.",
    "Outdated packages found": "Paquets obsolètes trouvés",
    "{} package(s) have available updates.":
        "{} paquet(s) ont des mises à jour disponibles.",
    "Apply the pending updates, and reboot if the kernel is among them.":
        "Appliquez les mises à jour en attente, et redémarrez si le noyau en fait partie.",
    "Refresh the package index, then apply the upgrades.":
        "Rafraîchissez l'index des paquets, puis appliquez les mises à niveau.",
    "Look at what is held back: those are usually the ones that matter, waiting on a dependency "
    "or a reboot.":
        "Regardez ce qui est retenu : ce sont en général ceux qui comptent, en attente d'une "
        "dépendance ou d'un redémarrage.",
    "Reboot if the kernel or libc was among them. A patched library does nothing for a process "
    "still running the old one.":
        "Redémarrez si le noyau ou la libc en faisaient partie. Une bibliothèque corrigée ne fait "
        "rien pour un processus qui exécute encore l'ancienne.",
    "Upgrade the outdated formulae, then check Software Update for the rest.":
        "Mettez à niveau les formules obsolètes, puis regardez Mise à jour de logiciels pour le "
        "reste.",
    "Update the formulae, then upgrade.": "Mettez les formules à jour, puis à niveau.",
    "Homebrew is not the whole machine: check Software Update for the parts Apple ships.":
        "Homebrew n'est pas toute la machine : regardez Mise à jour de logiciels pour ce qu'Apple "
        "livre.",

    "Windows updates are current": "Les mises à jour Windows sont à jour",
    "The most recent update ({}) was installed {} days ago.":
        "La mise à jour la plus récente ({}) a été installée il y a {} jours.",
    "Keep Windows Update enabled.": "Gardez Windows Update activé.",
    "Update history unavailable": "Historique des mises à jour indisponible",
    "Could not read the Windows update history, so the patch level is unknown.":
        "L'historique des mises à jour Windows n'a pas pu être lu : le niveau de correctifs est "
        "inconnu.",
    "Check Windows Update manually.": "Vérifiez Windows Update manuellement.",
    "Windows updates are behind": "Les mises à jour Windows ont du retard",
    "Run Windows Update and install the pending security updates.":
        "Lancez Windows Update et installez les mises à jour de sécurité en attente.",
    "Install everything Windows Update offers, then reboot.":
        "Installez tout ce que Windows Update propose, puis redémarrez.",
    "Check again after the reboot. Some updates only appear once the previous one is in.":
        "Vérifiez à nouveau après le redémarrage. Certaines mises à jour n'apparaissent qu'une "
        "fois la précédente installée.",
    "Windows Update covers Windows, not the applications on it. Update those too.":
        "Windows Update couvre Windows, pas les applications posées dessus. Mettez celles-ci à "
        "jour aussi.",

    "Autostart inventory": "Inventaire du démarrage automatique",
    "{} thing(s) start on their own at boot or at login, outside cron and the task scheduler.":
        "{} chose(s) démarrent d'elles-mêmes à l'amorçage ou à la connexion, en dehors de cron et "
        "du planificateur de tâches.",
    "Worth reading through once. Most of it is ordinary and the point is knowing which part.":
        "Mérite d'être parcouru une fois. L'essentiel est ordinaire, et l'intérêt est de savoir "
        "quelle partie ne l'est pas.",
    "This is the list cron and the task scheduler do not cover: desktop autostart entries, "
    "launch agents, user services, registry run keys and startup folders.":
        "C'est la liste que cron et le planificateur de tâches ne couvrent pas : entrées de "
        "démarrage automatique du bureau, agents de lancement, services utilisateur, clés Run du "
        "registre et dossiers de démarrage.",
    "It is the shortest list on the machine that says what runs without anybody asking, which is "
    "why it is worth reading once even though most of it is ordinary.":
        "C'est la liste la plus courte de la machine qui dise ce qui s'exécute sans que personne "
        "l'ait demandé, et c'est pour cela qu'elle vaut une lecture même si l'essentiel est "
        "ordinaire.",

    "Something starts itself from a temporary directory":
        "Quelque chose se lance depuis un répertoire temporaire",
    "{} autostart entry(ies) run a program out of a temporary or download directory. Software "
    "that was installed does not live there.":
        "{} entrée(s) de démarrage automatique exécutent un programme depuis un répertoire "
        "temporaire ou de téléchargement. Un logiciel qui a été installé n'habite pas là.",
    "Find out what put it there before you remove it.":
        "Cherchez ce qui l'a mise là avant de la supprimer.",
    "Nothing that was installed runs itself out of /tmp or out of a Downloads folder. Software "
    "that lives there is either something a person ran by hand once, or something that wants to "
    "be deleted on the next reboot and started again before it is.":
        "Rien de ce qui a été installé ne s'exécute depuis /tmp ni depuis un dossier "
        "Téléchargements. Un logiciel qui habite là est soit quelque chose qu'une personne a "
        "lancé à la main une fois, soit quelque chose qui veut être effacé au prochain "
        "redémarrage et relancé avant de l'être.",
    "Read the whole command in the evidence below, not just the path, and work out what it does.":
        "Lisez la commande entière dans les éléments ci-dessous, pas seulement le chemin, et "
        "établissez ce qu'elle fait.",
    "Removing the entry stops it starting. It does not remove whatever put the entry there, "
    "which is the part worth finding.":
        "Supprimer l'entrée l'empêche de démarrer. Cela ne supprime pas ce qui a mis l'entrée là, "
        "et c'est cela qui mérite d'être trouvé.",

    "Autostart entry with a suspicious command line":
        "Entrée de démarrage automatique avec une ligne de commande suspecte",
    "{} autostart entry(ies) name something that shows up far more often in malware than in "
    "ordinary software.":
        "{} entrée(s) de démarrage automatique nomment quelque chose qui apparaît bien plus "
        "souvent dans les logiciels malveillants que dans les logiciels ordinaires.",
    "Read each command in full and account for it.":
        "Lisez chaque commande en entier et rendez-en compte.",
    "The match is on one word in the command line. Read the whole line before deciding anything: "
    "the same word is in legitimate software too.":
        "La correspondance porte sur un mot de la ligne de commande. Lisez la ligne entière avant "
        "de décider quoi que ce soit : le même mot se trouve aussi dans des logiciels légitimes.",
    "If you cannot account for the entry, it starts every time this machine does, as whoever it "
    "is filed under.":
        "Si vous ne pouvez pas rendre compte de l'entrée, elle démarre à chaque démarrage de "
        "cette machine, sous l'identité à laquelle elle est rattachée.",
    "Where the entry is matters as much as what it says. One under a user rather than under the "
    "system needs no privileges to install, which is why it is the common one.":
        "Où se trouve l'entrée compte autant que ce qu'elle dit. Une entrée sous un utilisateur "
        "plutôt que sous le système ne demande aucun privilège pour être installée, et c'est pour "
        "cela qu'elle est la plus courante.",

    "A library is loaded into every process on this machine":
        "Une bibliothèque est chargée dans chaque processus de cette machine",
    "{} entry(ies) arrange for code to be loaded into processes that did not ask for it. Almost "
    "every machine has none of these.":
        "{} entrée(s) font en sorte que du code soit chargé dans des processus qui ne l'ont pas "
        "demandé. Presque toutes les machines n'en ont aucune.",
    "Identify what each one is. If you cannot, treat this machine as compromised.":
        "Identifiez chacune d'elles. Si vous n'y parvenez pas, traitez cette machine comme "
        "compromise.",
    "/etc/ld.so.preload names libraries the dynamic linker loads into every program that starts, "
    "before the program's own code runs. A library there can rewrite what ls, ps and netstat "
    "report.":
        "/etc/ld.so.preload nomme les bibliothèques que l'éditeur de liens dynamique charge dans "
        "chaque programme qui démarre, avant que le code du programme ne s'exécute. Une "
        "bibliothèque qui s'y trouve peut réécrire ce que rapportent ls, ps et netstat.",
    "It has legitimate uses and they are rare, and it is one of the oldest ways a rootkit hides. "
    "The file being present at all is the finding; which of the two it is depends on the "
    "library, and you need to know.":
        "Il a des usages légitimes et ils sont rares, et c'est l'un des plus vieux moyens qu'a un "
        "rootkit de se cacher. Le constat, c'est que le fichier soit présent ; lequel des deux "
        "c'est dépend de la bibliothèque, et vous devez le savoir.",
    "Work out which package owns each library named below. One that no package owns, on a "
    "machine where nobody remembers adding it, is the answer.":
        "Établissez quel paquet possède chaque bibliothèque nommée ci-dessous. Une qu'aucun "
        "paquet ne possède, sur une machine où personne ne se souvient de l'avoir ajoutée, c'est "
        "la réponse.",
    "A machine where this turns out to be hostile cannot be cleaned by deleting the file, "
    "because whatever wrote it is still there and the tools you would use to look are the ones "
    "being lied to.":
        "Une machine où cela se révèle hostile ne se nettoie pas en supprimant le fichier, parce "
        "que ce qui l'a écrit est toujours là et que les outils avec lesquels vous regarderiez "
        "sont précisément ceux à qui l'on ment.",
    "AppInit_DLLs loads a library into every process that links user32.dll. Winlogon's Shell and "
    "Userinit run before the desktop does, as the user logging in.":
        "AppInit_DLLs charge une bibliothèque dans chaque processus qui lie user32.dll. Shell et "
        "Userinit de Winlogon s'exécutent avant le bureau, sous l'identité de l'utilisateur qui "
        "se connecte.",
    "Windows ships one value in each of those and there is no ordinary reason for a second one. "
    "Modern Windows ignores AppInit_DLLs when Secure Boot is on, which is one more reason to "
    "check whether Secure Boot is on.":
        "Windows livre une valeur dans chacune d'elles et il n'y a aucune raison ordinaire d'en "
        "avoir une seconde. Un Windows moderne ignore AppInit_DLLs quand Secure Boot est actif, "
        "ce qui est une raison de plus de vérifier si Secure Boot est actif.",
    "Identify each entry below. If you cannot account for one, treat the machine as compromised "
    "rather than editing the value and moving on.":
        "Identifiez chaque entrée ci-dessous. Si vous ne pouvez pas rendre compte de l'une "
        "d'elles, traitez la machine comme compromise plutôt que de modifier la valeur et de "
        "passer à autre chose.",
}




# -- containers ------------------------------------------------------------

CONTAINERS = {
    "the docker socket, who can reach it, and what the containers can reach":
        "le socket docker, qui peut l'atteindre, et ce que les conteneurs atteignent",

    "The container socket is reachable by more than root":
        "Le socket des conteneurs est joignable par plus que root",
    "{} container socket(s) can be written to by somebody other than root. Talking to that "
    "socket is root on this machine, not root in a container.":
        "{} socket(s) de conteneurs sont accessibles en écriture à quelqu'un d'autre que root. "
        "Parler à ce socket, c'est être root sur cette machine, pas root dans un conteneur.",
    "Take write access back, and treat whoever had it as having been root.":
        "Reprenez l'accès en écriture, et considérez que quiconque l'avait a été root.",
    'The socket is the daemon\'s API, the daemon runs as root, and it will mount any path on the '
    'host into a container for anybody who asks. There is no privilege boundary between "can '
    'write to this socket" and "is root here".':
        "Le socket est l'API du démon, le démon tourne en root, et il montera n'importe quel "
        "chemin de l'hôte dans un conteneur pour qui le demande. Il n'y a aucune frontière de "
        "privilège entre « peut écrire sur ce socket » et « est root ici ».",
    "A world-writable socket is the same statement about every account on the machine, including "
    "the ones that exist for services rather than for people.":
        "Un socket inscriptible par tous dit la même chose de chaque compte de la machine, y "
        "compris ceux qui existent pour des services et non pour des personnes.",
    "The fix is the permission. The question afterwards is what had that access and what it did "
    "with it, since none of it went through sudo and none of it is in a log that says so.":
        "Le correctif est la permission. La question ensuite est de savoir qui avait cet accès et "
        "ce qu'il en a fait, puisque rien n'est passé par sudo et rien n'est dans un journal qui "
        "le dise.",
    "If something genuinely needs to drive the daemon, give it a socket-activated proxy that "
    "allows the calls it needs, rather than the socket itself.":
        "Si quelque chose a réellement besoin de piloter le démon, donnez-lui un proxy activé par "
        "socket qui n'autorise que les appels nécessaires, plutôt que le socket lui-même.",

    "Accounts that are root by way of the container group":
        "Comptes qui sont root par le groupe des conteneurs",
    "{} account(s) are in a group that can drive the container daemon. Each of them can become "
    "root on this machine with one command, without a password and without leaving a sudo entry "
    "behind.":
        "{} compte(s) appartiennent à un groupe qui peut piloter le démon de conteneurs. Chacun "
        "peut devenir root sur cette machine en une commande, sans mot de passe et sans laisser "
        "d'entrée sudo derrière lui.",
    "Treat this list as the list of administrators, or take people off it.":
        "Traitez cette liste comme la liste des administrateurs, ou retirez-en des gens.",
    "This is not a criticism of the setup, it is a statement about what the setup means. Anyone "
    "in this group can mount the host filesystem into a container and write to it as root.":
        "Ce n'est pas une critique de l'installation, c'est ce que cette installation signifie. "
        "Quiconque est dans ce groupe peut monter le système de fichiers de l'hôte dans un "
        "conteneur et y écrire en tant que root.",
    "So the list should be the same as the list of people you would give sudo to. Where it is "
    "longer, that difference is the finding.":
        "La liste devrait donc être la même que celle des personnes à qui vous donneriez sudo. "
        "Là où elle est plus longue, cette différence est le constat.",
    "It also matters that this route leaves no trace: sudo writes down who elevated and when, "
    "and this does not.":
        "Il compte aussi que ce chemin ne laisse aucune trace : sudo note qui a élevé ses "
        "privilèges et quand, celui-ci non.",
    "For an account that needs to build or run containers rather than administer the machine, "
    "rootless podman does the same job without the group.":
        "Pour un compte qui a besoin de construire ou lancer des conteneurs plutôt que "
        "d'administrer la machine, podman en mode rootless fait le même travail sans le groupe.",

    "Containers that can reach the host": "Conteneurs qui atteignent l'hôte",
    "{} of the {} running container(s) have been given something that takes them past their own "
    "boundary. Two of these routes need no exploit at all, only the access they were started "
    "with.":
        "{} des {} conteneur(s) en cours d'exécution ont reçu quelque chose qui les fait sortir "
        "de leur propre périmètre. Deux de ces chemins ne demandent aucun exploit, seulement "
        "l'accès avec lequel ils ont été démarrés.",
    "For each one, decide whether it still needs what it was given.":
        "Pour chacun, décidez s'il a encore besoin de ce qu'on lui a donné.",
    "Read the evidence below one container at a time. Each line says what that container reaches "
    "and why it matters; they are not the same problem.":
        "Lisez les éléments ci-dessous un conteneur à la fois. Chaque ligne dit ce que ce "
        "conteneur atteint et pourquoi cela compte ; ce ne sont pas le même problème.",
    "Most of these were added to make something work once and never taken back. A monitoring "
    "agent that needed the host process table two years ago is the usual shape.":
        "La plupart ont été ajoutés pour faire marcher quelque chose une fois et n'ont jamais été "
        "repris. Un agent de supervision qui avait besoin de la table des processus de l'hôte il "
        "y a deux ans en est la forme habituelle.",
    "privileged and a mounted docker socket are the two that are not a hardening question: "
    "either one is root on this host for anything running in that container.":
        "privileged et un socket docker monté sont les deux qui ne relèvent pas du durcissement : "
        "l'un comme l'autre, c'est root sur cet hôte pour tout ce qui tourne dans ce conteneur.",
    "Where the access is genuinely needed, narrow it. A specific capability is not the same as "
    "privileged, and a specific bind mount is not the same as the whole filesystem.":
        "Là où l'accès est réellement nécessaire, resserrez-le. Une capacité précise n'est pas la "
        "même chose que privileged, et un montage précis n'est pas tout le système de fichiers.",

    "Running containers inventory": "Inventaire des conteneurs en cours d'exécution",
    "{} container(s) are running on this machine.":
        "{} conteneur(s) sont en cours d'exécution sur cette machine.",
    "Worth knowing what is running, and which image each of them came from.":
        "Il vaut la peine de savoir ce qui tourne, et de quelle image chacun est issu.",
    "An image name without a tag, or with :latest, does not say which version is running. That "
    "is the thing you will want to know on the day one of them has a CVE against it.":
        "Un nom d'image sans étiquette, ou avec :latest, ne dit pas quelle version tourne. C'est "
        "précisément ce que vous voudrez savoir le jour où l'une d'elles portera une CVE.",
    "The CVE module does not see inside these. It reads the packages installed on the host, and "
    "a container brings its own.":
        "Le module CVE ne voit pas à l'intérieur. Il lit les paquets installés sur l'hôte, et un "
        "conteneur apporte les siens.",

    "The container daemon accepts connections over the network":
        "Le démon de conteneurs accepte des connexions par le réseau",
    "The daemon is configured to listen on {}. Client certificates are required, which is what "
    "makes that safe.":
        "Le démon est configuré pour écouter sur {}. Des certificats client sont exigés, et c'est "
        "ce qui rend cela sûr.",
    "The daemon is configured to listen on {}, with no client certificate required. Anyone who "
    "can reach that port is root on this machine.":
        "Le démon est configuré pour écouter sur {}, sans exiger de certificat client. Quiconque "
        "peut atteindre ce port est root sur cette machine.",
    "Take it off the network, or put mutual TLS in front of it.":
        "Retirez-le du réseau, ou mettez du TLS mutuel devant.",
    "Keep the certificate requirement, and check who can reach the port.":
        "Gardez l'exigence de certificat, et vérifiez qui peut atteindre le port.",
    "The daemon API has no authentication of its own. Whatever can open that socket can start a "
    "container that mounts the host filesystem, which is root on this machine from anywhere the "
    "port is reachable.":
        "L'API du démon n'a aucune authentification propre. Ce qui peut ouvrir ce socket peut "
        "démarrer un conteneur montant le système de fichiers de l'hôte, ce qui est root sur "
        "cette machine depuis partout où le port est joignable.",
    'The best fix is not to expose it. Where a remote client genuinely needs it, "docker context" '
    'over SSH does the same job with authentication that already exists.':
        "Le meilleur correctif est de ne pas l'exposer. Là où un client distant en a réellement "
        "besoin, « docker context » par SSH fait le même travail avec une authentification qui "
        "existe déjà.",
    "If it must be a TCP port, it needs mutual TLS: --tlsverify with a CA, a server certificate "
    "and a client certificate. TLS without client verification encrypts the connection and "
    "authenticates nobody.":
        "S'il doit s'agir d'un port TCP, il lui faut du TLS mutuel : --tlsverify avec une AC, un "
        "certificat serveur et un certificat client. Du TLS sans vérification du client chiffre "
        "la connexion et n'authentifie personne.",
    "Either way, restrict who can reach the port at the firewall as well. This is the port "
    "internet-wide scanners look for by name.":
        "Dans tous les cas, restreignez aussi au pare-feu qui peut atteindre le port. C'est le "
        "port que les scanners à l'échelle d'Internet cherchent nommément.",
}


STRINGS = {**INTERFACE, **ENGINE, **SYSTEM, **NETWORK, **AUTH, **FILES,
           **HARDENING, **SECRETS, **CVE, **CONTAINERS}
