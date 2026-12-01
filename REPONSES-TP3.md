# TP 3 — StayBook sécurisé : DevSecOps avec Trivy, Kyverno et Argo CD

> Parties 0 à 5 (cœur du TP). Les parties 6 et 7 sont optionnelles et ne sont pas traitées.
> Sorties relevées sur ma machine le 1er décembre 2026 (Trivy 0.77.0, Kyverno 1.20, Argo CD 3.5.3, cluster kind `argocd-tp`). Les nombres de failles changent tous les jours.

---

## Étape 1 — Repartir, et payer une dette du TP 2

### Question 1
`staybook-dev` et `staybook-prod` sont **OutOfSync / Degraded** (ou Progressing bloqué) : les pods PostgreSQL restent en `CreateContainerConfigError`, car les Secrets `postgres-hotels` et `postgres-reservations` n'existent pas. Chaque SealedSecret porte un message du type :
`no key could decrypt secret (POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER)`.

C'est ce qu'on avait prédit à la question 23 du TP 2 : les SealedSecrets commités dans Git ont été chiffrés avec la **clé publique de l'ancien contrôleur** Sealed Secrets. La clé privée correspondante (Secret `sealed-secrets-key…` dans `kube-system`, de type `kubernetes.io/tls`) a été générée par le contrôleur au premier démarrage et a **disparu avec l'ancien cluster**. Le nouveau contrôleur a généré une nouvelle paire de clés : il ne peut pas déchiffrer ce qui a été chiffré pour l'autre. Personne ne peut recréer cette clé : c'est une clé aléatoire, elle n'était sauvegardée nulle part (et c'est précisément le principe du chiffrement asymétrique : sans clé privée, le contenu est illisible, même par nous).

Sortie observée (`argocd app list` : `staybook-dev` et `staybook-prod` en **OutOfSync / Degraded**, pods PostgreSQL bloqués en création car le Secret référencé n'existe pas) :

```
$ kubectl -n staybook-dev get sealedsecret
NAME                    STATUS                                                                        SYNCED   AGE
postgres-hotels         no key could decrypt secret (POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER)   False    75s
postgres-reservations   no key could decrypt secret (POSTGRES_DB, POSTGRES_PASSWORD, POSTGRES_USER)   False    75s
```

### Question 2
La dernière partie du script fait ce qu'on n'avait pas fait au TP 2 : elle **exporte la clé privée du contrôleur** (`kubectl -n kube-system get secret -l sealedsecrets.bitnami.com/sealed-secrets-key -o yaml`) dans un fichier `~/sealed-secrets-cle-privee-AAAAMMJJ-HHMM.yaml`, en `chmod 600`.

Chez moi : `== clé privée sauvegardée dans /c/Users/thypu/sealed-secrets-cle-privee-20261201-1723.yaml (HORS du dépôt : ne la commitez jamais)` (sous Windows, le `chmod 600` est sans effet réel sur NTFS : le fichier reste lisible par mon compte utilisateur, raison de plus pour le mettre ensuite dans un coffre).

Le fichier est écrit dans le **répertoire personnel** (`$HOME`), **hors du dépôt** : cette clé déchiffre tous les SealedSecrets. La commiter reviendrait à publier tous les mots de passe en clair à quiconque lit le dépôt — tout l'intérêt de Sealed Secrets disparaîtrait.

En entreprise, on la range dans un **coffre de secrets** (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager…) ou un stockage de sauvegarde chiffré à accès restreint (quelques administrateurs, accès journalisé), idéalement aussi une copie hors ligne pour la reprise après sinistre.

### Question 3
La synchronisation était bloquée sur la **vague (sync wave) des bases PostgreSQL** : Argo CD applique les vagues dans l'ordre et attend que les ressources d'une vague soient **Healthy** avant de passer à la suivante. Les StatefulSets PostgreSQL ne deviennent jamais Healthy (Secret absent) → l'opération reste « en cours », en attente. Message relevé (`kubectl -n argocd get app staybook-dev -o jsonpath='{.status.operationState…}'`) :
`Running | waiting for healthy state of apps/StatefulSet/postgres-hotels and 1 more resources | 681154e…` — l'opération est figée sur l'**ancienne révision** `681154e`, alors que `main` était déjà à `03db01e` (secrets rechiffrés). Après `terminate-op`, l'Application affiche `Failed last sync attempt to [681154e…]: Operation terminated`, puis l'auto-sync repart sur la nouvelle révision : les SealedSecrets passent `SYNCED True` et tout devient Synced / Healthy.

Un nouveau commit ne suffit pas : tant qu'une opération de sync est en cours, Argo CD **ne lance pas de nouvelle opération** ; il continue d'attendre la santé de l'ancienne (avec l'ancienne révision). Il faut l'interrompre explicitement (`argocd app terminate-op`) pour qu'une nouvelle synchro, avec les nouveaux SealedSecrets, démarre.

En production, la panne aurait duré **le temps de comprendre**, pas le temps de taper les commandes : diagnostiquer que la clé est perdue, qu'il faut rechiffrer, puis qu'Argo CD est coincé sur une ancienne opération. Les commandes prennent une minute, le diagnostic peut prendre des heures.

---

## Étape 2 — Regarder ce qu'on livre

### Question 4
Scan du 1er décembre 2026 (Trivy 0.77.0), cible `staybook-front:v1 (alpine 3.21.3)` :

```
Total: 235 (UNKNOWN: 0, LOW: 49, MEDIUM: 109, HIGH: 74, CRITICAL: 3)
```

Avec `--severity HIGH,CRITICAL` : `Total: 77 (HIGH: 74, CRITICAL: 3)`. Les 3 CRITICAL : `brotli-libs` CVE-2026-111497 (1.1.0-r2 → 1.1.1-r0) et `libcrypto3` / `libssl3` CVE-2026-31789 (OpenSSL, 3.3.3-r0 → 3.3.7-r0). Paquets touchés : brotli-libs, c-ares, curl/libcurl, libcrypto3/libssl3, libexpat, libpng, libxml2, libxslt, musl, nghttp2-libs, pcre2, tiff, zlib.

Colonnes :
- **Installed Version** : version du paquet réellement présente dans l'image ;
- **Fixed Version** : première version qui corrige la faille (vide s'il n'existe pas encore de correctif) ;
- **Status** : état du correctif — `fixed` (un correctif existe), `affected` (vulnérable, pas de correctif), `will_not_fix` (l'éditeur ne corrigera pas), etc.

Nous n'avons écrit aucune de ces failles : elles viennent de l'**image de base** (`FROM nginx:1.27-alpine`) — paquets Alpine (openssl, libxml2, curl, musl…) et nginx lui-même. On hérite de tout ce qu'il y a dans l'image de base.

### Question 5
`--ignore-unfixed` masque les failles **sans correctif disponible**. C'est raisonnable pour un pipeline bloquant car on ne bloque que sur ce qu'on **peut réellement corriger** (mettre à jour un paquet ou l'image de base). Bloquer sur une faille sans correctif paralyserait les livraisons sans aucune action possible.

Observé sur `staybook-front:v1` : `--ignore-unfixed` ne change rien ce jour-là (77 → 77, toutes les failles HIGH/CRITICAL ont une *Fixed Version*) : l'image de base est simplement très en retard (alpine 3.21.3), un rebuild sur une base à jour suffirait à corriger l'essentiel.

On ne bloque pas sur MEDIUM/LOW : elles sont très nombreuses, souvent peu exploitables dans notre contexte ; bloquer dessus rendrait le pipeline rouge en permanence, et l'équipe finirait par contourner ou désactiver le contrôle (« fatigue d'alerte »). On bloque sur ce qui est grave, on **trace** le reste (rapport complet dans l'onglet Security).

### Question 6
- **alpine** : les paquets du système d'exploitation de l'image (apk), qui viennent du **`FROM node:20-alpine`** ;
- **node-pkg** : les paquets npm trouvés dans l'image. Deux origines, visibles dans les chemins :
  - `app/node_modules/…` (ex. `body-parser`, `follow-redirects`) : nos dépendances, qui dépendent de notre **`package.json`** (via `npm install`) ;
  - `usr/local/lib/node_modules/npm/node_modules/…` (ex. `cross-spawn`, `tar`, `glob`, `minimatch`, `sigstore`) : les dépendances de **npm lui-même**, livré par l'image de base — elles viennent donc du `FROM`, pas de nous.

Observé (`--severity HIGH,CRITICAL`) : cible `alpine 3.23.4` → `Total: 7 (HIGH: 7, CRITICAL: 0)` ; cible `Node.js (node-pkg)` → `Total: 25 (HIGH: 23, CRITICAL: 2)` (les 2 CRITICAL : `cross-spawn` 7.0.3 et `tar` 6.2.1, tous deux dans le npm de l'image de base).

### Question 7
`trivy config front/` : `Tests: 27 (SUCCESSES: 25, FAILURES: 2)` — `Failures: 2 (LOW: 1, HIGH: 1)` :
- **DS-0002 (HIGH)** : *Specify at least 1 USER command in Dockerfile with non-root user as argument* — aucune instruction `USER` dans le Dockerfile, le conteneur tourne donc en root (« can lead to a container escape situation ») ;
- DS-0026 (LOW) : *Add HEALTHCHECK instruction in your Dockerfile* (bonne pratique, non bloquante).

Côté manifests, `trivy config --severity HIGH,CRITICAL base/` signale sur **chacun** des 9 workloads (front, gateway, hotels/reservations-service, les 2 PostgreSQL, qdrant, ollama, rag-service) **KSV-0118 (HIGH)** : *using the default security context, which allows root privileges* — même reproche, vu depuis Kubernetes : rien n'empêche les pods de tourner en root.

Un conteneur n'est pas une VM : il partage le **noyau** de l'hôte. Root dans le conteneur = UID 0 sur le noyau du nœud. En cas de faille d'évasion (bug noyau, runtime, volume monté, capability en trop, conteneur privilégié), l'attaquant devient root sur le nœud et peut atteindre les autres pods et les secrets du nœud. En non-root, une évasion donne au plus un utilisateur sans privilèges : on limite les dégâts (défense en profondeur).

### Question 8
Pour un projet Node, Trivy lit le **fichier de verrouillage** : `package-lock.json` (ou `yarn.lock` / `pnpm-lock.yaml`). `package.json` ne contient que des plages de versions (`^4.18.0`), pas les versions exactes. Il **n'existe pas** dans `gateway/` (qui ne contient que `Dockerfile`, `package.json` et `src/`), ni nulle part dans `staybook-src` : `trivy fs --scanners vuln .` affiche un rapport vide (`Target: -`, rien à analyser).

Conséquence : `npm install` sans lock résout les versions **au moment du build** : deux builds du même commit peuvent embarquer des versions différentes. Le build n'est pas reproductible, on ne sait pas ce qu'on livre avant d'avoir construit l'image, et on ne peut pas scanner les sources. Il faudrait commiter `package-lock.json` et utiliser `npm ci`.

### Question 9
1. **securite-code** : avant de construire, vérifie la configuration — `trivy config` sur le Dockerfile du front (mauvaises pratiques HIGH/CRITICAL) et `trivy fs --scanners secret` sur tout le dépôt (tokens, clés, mots de passe oubliés).
2. **build-scan-push** (n'a lieu que si le 1 passe : `needs: securite-code`) : construit l'image **localement**, la scanne (rapport SARIF envoyé dans l'onglet Security), applique la **barrière** (HIGH/CRITICAL avec correctif, hors `.trivyignore` → `exit-code 1`), puis seulement publie l'image multi-arch sur ghcr.io, produit le **SBOM** CycloneDX (artefact) et **signe** l'image avec cosign.
3. **update-gitops** (`needs: build-scan-push`) : écrit le nouveau tag dans `overlays/dev/kustomization.yaml` du dépôt GitOps (commit + push) → Argo CD déploie en dev.

Garantie : le premier build utilise `load: true` (l'image est chargée dans le Docker **du runner** seulement, sous le nom `staybook-front:scan`, rien n'est poussé). La connexion à ghcr.io et le build avec `push: true` sont des étapes **placées après** la barrière. Si la barrière échoue (`exit-code 1`), le job s'arrête : les étapes suivantes (login, push, signature) ne s'exécutent jamais, et `update-gitops` non plus.

### Question 10
Un **tag Git** (`v4`) est une simple étiquette pointant vers un commit ; le propriétaire du dépôt de l'action — ou **quiconque a compromis son compte ou son token** — peut le **déplacer** vers un autre commit (`git tag -f v4 <commit> && git push -f --tags`). Tous les workflows qui référencent `@v4` exécutent alors le nouveau code sans que rien ne change chez eux.

**tj-actions/changed-files (mars 2025, CVE-2025-30066)** : un attaquant a compromis un token du mainteneur et a déplacé **la plupart des tags de version** de l'action vers un commit malveillant. Ce code affichait les secrets de la CI (tokens, clés cloud…) dans les logs des workflows — publics pour les dépôts publics. Des dizaines de milliers de dépôts utilisaient l'action. Les dépôts qui l'avaient épinglée par **SHA de commit** n'étaient pas touchés : un SHA désigne un contenu précis et immuable, on ne peut pas le faire pointer vers un autre code.

`permissions: {}` en tête de fichier : le `GITHUB_TOKEN` n'a **aucun droit par défaut** ; chaque job déclare explicitement les permissions dont il a besoin (`contents: read`, `packages: write`, `id-token: write`…). Principe du moindre privilège : une étape compromise ne peut faire que ce que son job autorise.

### Question 11
Le job **securite-code** échoue, à l'étape **« Dockerfile — mauvaises configurations »** (`trivy config --exit-code 1 front/`), avec le message (run `46697976240`) :

```
Tests: 20 (SUCCESSES: 19, FAILURES: 1)
Failures: 1 (HIGH: 1, CRITICAL: 0)
DS-0002 (HIGH): Specify at least 1 USER command in Dockerfile with non-root user as argument
Process completed with exit code 1.
```

(Le DS-0026 « HEALTHCHECK », LOW, n'apparaît plus : la CI filtre sur `--severity HIGH,CRITICAL`.) L'étape « secrets » s'exécute quand même (`if: !cancelled()`) et passe.

Les deux autres jobs **n'ont pas tourné** (skipped, à cause de `needs`). **Aucune image** n'a été publiée, StayBook dev **n'a pas changé** (pas de commit dans `overlays/dev`). C'est exactement le reproche de la question 7, désormais appliqué automatiquement.

### Question 12
- `nginx:1.27-alpine` est remplacé par **`nginxinc/nginx-unprivileged:1.27-alpine`** (même nginx 1.27, mais prévu pour tourner sans root).
- Le port passe de 80 à **8080** car un utilisateur non-root **ne peut pas ouvrir un port < 1024** (ports privilégiés, nécessitent root ou la capability `NET_BIND_SERVICE`).
- **`USER 101`** (UID numérique) plutôt que `USER nginx` : avec `runAsNonRoot: true`, le kubelet doit vérifier que l'utilisateur n'est pas root **sans lire le `/etc/passwd` de l'image**. Avec un nom, il ne peut pas conclure et refuse le pod (`image has non-numeric user… cannot verify user is non-root`). L'UID 101 est l'utilisateur nginx de cette image.

### Question 13
Le premier job passe. Le pipeline s'arrête dans **build-scan-push**, à l'étape **« Scan de l'image — barrière »**.
Run `46698236985` : `staybook-front:scan (alpine 3.21.3)` → **`Total: 75 (HIGH: 72, CRITICAL: 3)`** (avec `--ignore-unfixed`). Les étapes suivantes (connexion ghcr.io, push, SBOM, signature) sont **skipped**, et `update-gitops` aussi : toujours aucune image publiée. Le rapport SARIF, lui, a bien été envoyé à l'onglet Security (il est produit **avant** la barrière). Le léger écart avec mon scan local de `staybook-front:v1` (77) s'explique par la nouvelle image de base `nginx-unprivileged`, qui ne contient pas exactement les mêmes paquets — mais c'est toujours Alpine 3.21.3.

Les deux problèmes **n'étaient pas liés** : passer en non-root n'a rien changé aux paquets (toujours nginx 1.27 et la même base Alpine). Le problème « root » **se voit dans le Dockerfile** (absence de `USER`, détecté par `trivy config` sans construire) ; le problème « failles » **ne se voit que dans l'image** (versions des paquets réellement installés, détecté par `trivy image`).

### Question 14
Résultat du troisième push (run `46698619790`) : les **trois jobs passent**. La barrière affiche `staybook-front:scan (alpine 3.24.2) │ alpine │ 0` : **0 faille HIGH/CRITICAL** (contre 75 avant, base passée d'Alpine 3.21.3 à 3.24.2). Image publiée : `ghcr.io/pochetalex/staybook-front:sha-3cbb6e6`, et à côté dans Packages un second objet taggé `sha256-0f77ae91…` : la **signature cosign** (le tag reprend l'empreinte de l'image signée). Dans l'onglet Security → Code scanning, les alertes ouvertes par le run précédent sont passées à l'état **fixed** (le nouveau rapport ne les contient plus).

- **La version (1.31 au lieu de 1.27)** : version récente de nginx et de la base Alpine, avec les correctifs des failles connues de l'ancienne version.
- **La variante `slim`** : image minimale, beaucoup moins de paquets installés → **surface d'attaque réduite**. C'est elle qui **réduira le nombre de failles futures** : un paquet absent ne peut pas devenir vulnérable.
- **`apk upgrade`** : applique les correctifs Alpine publiés **depuis la construction de l'image de base** (on passe `USER root` le temps de la commande, puis on revient à `USER 101`).

### Question 15
Un **SBOM** (*Software Bill of Materials*) est l'**inventaire complet** des composants d'une image : chaque paquet (OS et bibliothèques applicatives) avec son nom, sa version, sa licence, son identifiant (purl), ici au format **CycloneDX** (JSON). L'artefact `sbom-front-sha-…` contient `metadata` (image, outil, date) et une liste `components` (paquets apk : nginx, openssl, musl, busybox, …) et leurs dépendances.
Mon fichier (`sbom-front-sha-3cbb6e6`, `sbom.cdx.json`) : format **CycloneDX 1.7**, produit par **trivy 0.77.0**, **22 composants** : 1 `operating-system` (**alpine 3.24.2**) et 21 `library`, par exemple `alpine-baselayout 3.7.2-r1`, `apk-tools 3.0.11-r0`, `libcrypto3`, `libssl3`, `ssl_client`… chacun avec son identifiant universel, ex. `pkg:apk/alpine/apk-tools@3.0.11-r0?arch=x86_64&distro=3.24.2`. (Très peu de composants : c'est l'effet de la variante `slim`.)

**Log4Shell** (CVE-2021-44228, décembre 2021) : faille critique d'exécution de code à distance dans la bibliothèque Java Log4j, présente un peu partout, souvent en dépendance indirecte. Les entreprises ont passé des jours à chercher où elle se trouvait. Avec un SBOM par image, on répond en quelques secondes à : **« quelles images (et donc quels services en production) contiennent cette bibliothèque, et dans quelle version ? »** — un simple `grep`/requête sur les SBOM, sans rien reconstruire.

### Question 16
Deux pods front coexistent :
- l'**ancien** `front-fbbd558f6-pxpf7` (image `ghcr.io/pochetalex/staybook-front:sha-50cb92a`, celle du TP 2 : nginx root sur le port 80) est **prêt** (`1/1`) ;
- le **nouveau** `front-58cdbbf445-925s8` (image `ghcr.io/pochetalex/staybook-front:sha-3cbb6e6`, nginx non-root sur **8080**) est `Running` mais **pas prêt** (`0/1`) : la `readinessProbe` du manifest (`http-get http://:80/`) interroge toujours le **port 80**, où plus rien n'écoute →
  `Warning  Unhealthy  Readiness probe failed: Get "http://10.244.0.65:80/": dial tcp 10.244.0.65:80: connect: connection refused`.

`curl http://localhost:8081` renvoie quand même **200**.

Le site répond quand même car le rolling update ne supprime l'ancien pod qu'une fois le nouveau prêt ; le Service n'envoie le trafic qu'aux pods **Ready** → tout part vers l'ancien pod.

Leçon : une image et son manifest forment un **contrat** (port d'écoute, utilisateur, chemins, variables d'environnement, sondes). Changer l'un sans l'autre casse le déploiement ; ils doivent évoluer ensemble.

### Question 17
Le Service garde `port: 80` et seul `targetPort` passe à 8080 : les **clients** du Service (NodePort 30081/30082, autres pods qui appellent `front:80`) ne voient **aucun changement**. Seule la redirection interne Service → conteneur change. C'est préférable car on découple l'interface exposée de l'implémentation : on change le conteneur sans toucher à ceux qui l'appellent.

Sans promouvoir l'image dans la même pull request, la prod aurait reçu le nouveau manifest (sonde et `targetPort` sur 8080) avec l'**ancienne image** `v1` qui écoute sur 80 : le Service aurait immédiatement envoyé le trafic sur le port 8080 des pods existants, où rien n'écoute → **site prod coupé**, et les nouveaux pods ne seraient jamais devenus prêts. D'où une seule PR : manifest + image ensemble.

### Question 18
Le fichier impose, pour chaque faille ignorée : **l'identifiant** (CVE), **qui a décidé**, **pourquoi** (composant non utilisé, correctif inexistant…) et une **date d'expiration** (`exp:AAAA-MM-JJ`).

La date d'expiration évite qu'une exception devienne permanente et oubliée : à l'échéance, Trivy signale de nouveau la faille, la CI redevient rouge, et l'équipe doit **réévaluer** (un correctif existe peut-être, le contexte a peut-être changé).

Ce fichier doit être modifiable seulement par des **responsables sécurité / tech leads**, via **`CODEOWNERS`** (ex. `/.trivyignore @org/equipe-securite`) combiné à la **branch protection** avec « Require review from Code Owners » : n'importe quel développeur peut proposer, mais la fusion exige l'approbation des propriétaires.

« Ignorer une faille », c'est la masquer pour que le pipeline passe. « Accepter un risque », c'est une **décision documentée, justifiée, nominative et limitée dans le temps**, prise par quelqu'un qui en a la responsabilité, et revue régulièrement.

---

## Étape 3 — Un cluster qui sait dire non

### Question 19
L'Application `kyverno` est **Unknown / Unknown** (Sync Status et Health Status), colonne CONDITIONS `InvalidSpecError(2)`. Sortie de `argocd app get kyverno` :

```
CONDITION         MESSAGE
InvalidSpecError  application destination server 'https://kubernetes.default.svc' and namespace 'kyverno' do not match any of the allowed destinations in project 'platform'
InvalidSpecError  application repo https://kyverno.github.io/kyverno is not permitted in project 'platform'
```

Rien n'a été installé (pas de namespace `kyverno`). Après l'ajout du dépôt Helm et de la destination `kyverno` dans le projet `platform` (commit « le projet platform autorise Kyverno »), l'Application passe `Synced to 3.10.0` puis `Healthy` en ~3 minutes.

C'est **Argo CD** qui refuse, grâce à l'**AppProject `platform`** (`sourceRepos` et `destinations`) — comme à la question 20 du TP 2. C'est une bonne nouvelle : Kyverno pourra accepter ou refuser **toute** création d'objet dans le cluster. Ajouter un tel outil doit être une décision explicite, visible et relue (modification de `00-projects.yaml`, fichier protégé par CODEOWNERS), pas l'effet de bord d'un simple fichier déposé dans `argocd/apps/`.

### Question 20
**`ServerSideApply=true`** : les CRD de Kyverno sont très volumineuses. Un `kubectl apply` classique (client-side) stocke tout l'objet dans l'annotation `kubectl.kubernetes.io/last-applied-configuration`, limitée à **262 144 octets** → erreur `metadata.annotations: Too long`. Le server-side apply n'utilise pas cette annotation (suivi des champs par `managedFields`). C'est la même raison que `kubectl apply -k argocd-install --server-side` pour les CRD d'Argo CD.

Le chart installe **4 contrôleurs** :
- **admission-controller** : reçoit les requêtes des webhooks d'admission, valide/modifie les objets à la création/modification ;
- **background-controller** : applique les règles aux ressources déjà existantes (mutations/générations en arrière-plan) ;
- **reports-controller** : produit les **PolicyReports** (résultats des évaluations) ;
- **cleanup-controller** : supprime des ressources selon des règles de nettoyage (CleanupPolicy, TTL).

```
$ kubectl -n kyverno get pods
NAME                                            READY   STATUS              RESTARTS   AGE
kyverno-admission-controller-b5f755d76-vzjvw    1/1     Running             0          3m20s
kyverno-background-controller-fbf6dc4b9-jbdw8   1/1     Running             0          3m20s
kyverno-cleanup-controller-c9cc448b4-lwl5w      1/1     Running             0          3m20s
kyverno-migrate-resources-tlvk5                 0/1     ContainerCreating   0          10s
kyverno-reports-controller-758c89b484-dmd9b     1/1     Running             0          3m20s
$ kubectl get crd | grep kyverno.io | wc -l
20
```
(`kyverno-migrate-resources` n'est pas un contrôleur mais un Job ponctuel du chart, qui migre les ressources stockées vers la dernière version d'API puis se termine.)

Si les pods Kyverno sont arrêtés : tout dépend du **`failurePolicy`** des webhooks. Avec **`Fail`** (valeur par défaut des règles Kyverno), l'API server ne peut plus joindre le webhook et **refuse** toutes les requêtes concernées : plus aucun pod ne peut être créé dans les namespaces visés (plus de déploiement, de redémarrage, de rescheduling). Avec **`Ignore`**, les requêtes passent **sans aucun contrôle** : le cluster reste fonctionnel mais les règles ne protègent plus rien. Choix entre disponibilité et sécurité. (Kyverno exclut par défaut ses propres namespaces et `kube-system` pour éviter de bloquer le cluster entier.)

### Question 21
Dans `disallow-latest-tag.yaml` :
- **`matchConstraints.resourceRules`** : les objets **`pods`** (`apiGroups: [""]`, `v1`), opérations **CREATE** et **UPDATE** ;
- **`namespaceSelector`** : uniquement les namespaces **`staybook-dev`** et **`staybook-prod`** ;
- **`validations`** : chaque conteneur (y compris `initContainers`) doit avoir un tag ou un digest (`:` ou `@`), et aucun ne doit finir par `:latest` ;
- **`validationActions: [Audit]`** : en cas d'échec, on **enregistre** le résultat dans un PolicyReport sans bloquer (en `Deny`, la requête est refusée).

Les expressions sont écrites en **CEL** (*Common Expression Language*), le même langage que les `ValidatingAdmissionPolicy` natives de Kubernetes.

`kube-system`, `argocd` et `concierge` ne sont pas concernés car ils contiennent des composants **tiers ou système** (CoreDNS, kube-proxy, Argo CD, Ollama, Qdrant…) dont on ne maîtrise pas les images : ils ne respectent pas forcément ces règles, et les bloquer pourrait casser le cluster ou la plateforme. C'est **défendable** pour démarrer (on durcit d'abord ce qu'on maîtrise), à condition que ce soit une exclusion **consciente et temporaire** : à terme, il faudrait leur appliquer des règles adaptées (exceptions ciblées plutôt qu'exclusion totale), car ce sont des cibles de choix.

### Question 22
D'après les rapports (avant durcissement) :
- **require-run-as-nonroot** : échoue sur **tous les pods** de dev et de prod (front, gateway, hotels-service, reservations-service, postgres-hotels-0, postgres-reservations-0) — aucun ne déclare `runAsNonRoot` ni `allowPrivilegeEscalation: false` ;
- **require-requests-limits** : échoue sur les pods **PostgreSQL** (et leurs **StatefulSets**), qui ne déclarent pas de `resources` ;
- **disallow-latest-tag** : passe (toutes les images ont un tag explicite : `v1`, `sha-…`, `postgres:16-alpine`).

Observé (`kubectl get policyreport -n staybook-dev -o wide`, extrait ; les 3 règles sont `READY true`) :

```
KIND          NAME                                    PASS   FAIL
StatefulSet   postgres-hotels                         1      1
StatefulSet   postgres-reservations                   1      1
Deployment    front / gateway / hotels-service / …    2      0
Pod           front-79d6c4f6d5-2bdqv                  2      1
Pod           gateway-7dfd77b7f6-68vjc                2      1
Pod           hotels-service-6d499848cf-ghq4r         2      1
Pod           reservations-service-5555644b5f-26gnb   2      1
Pod           postgres-hotels-0                       1      2
Pod           postgres-reservations-0                 1      2
```

Messages des échecs (identiques en prod, avec deux pods par service sans état) :
- `require-run-as-nonroot` sur chaque **Pod** : « runAsNonRoot: true est obligatoire (au niveau du pod ou de chaque conteneur). » — y compris le **front**, dont l'image tourne pourtant déjà en `USER 101` : la règle vérifie le **manifest**, pas l'image ; rien ne garantit au cluster que l'image ne repassera pas en root ;
- `require-requests-limits` sur les **Pods** et les **StatefulSets** PostgreSQL : « Chaque conteneur doit déclarer resources.requests.cpu et resources.requests.memory. ».

Les Deployments, eux, passent (2/0) : `require-run-as-nonroot` est volontairement **limitée aux pods** (`autogen.podControllers.controllers: []`), et leurs conteneurs déclarent bien des `resources`.

Le mode **Audit** sert à **mesurer l'écart** entre l'existant et la règle sans rien casser : on sait quels objets seraient refusés, on les corrige, puis on passe en Deny. Une entreprise ne commence jamais en bloquant : elle risquerait d'arrêter des déploiements en production (ou un redémarrage de pod) du jour au lendemain, sur des applications qui tournaient très bien, sans que les équipes aient eu le temps de s'adapter.

### Question 23
**Autogen** : Kyverno génère automatiquement, à partir d'une règle écrite pour les **pods**, des règles équivalentes pour les **contrôleurs de pods** (Deployment, StatefulSet, DaemonSet, Job, CronJob, ReplicaSet), en vérifiant leur `spec.template`.

Observé : les rapports contiennent des lignes `Deployment`, `ReplicaSet` et `StatefulSet` pour `require-requests-limits` et `disallow-latest-tag` (règles autogen), mais **pas** pour `require-run-as-nonroot`, dont l'autogen est désactivé exprès (`podControllers.controllers: []`) : comme la mutation de la partie 3.4 ajoute le `securityContext` **au pod**, un Deployment sans ce bloc doit rester accepté.

Intérêt de vérifier le Deployment : l'erreur est détectée **au moment où on applique le Deployment** — la requête est refusée immédiatement et l'erreur remonte à celui qui déploie (Argo CD affiche une sync en échec). Si on attend le pod, le Deployment est accepté, puis c'est le **ReplicaSet** qui échoue à créer ses pods en silence : on ne voit le problème qu'en fouillant les événements, et le déploiement reste à moitié fait.

### Question 24
Le nouveau pod est en **`CreateContainerConfigError`**, avec le message :
`Warning  Failed  kubelet  spec.containers{gateway}: Error: container has runAsNonRoot and image will run as root (pod: "gateway-78f9955477-qcmzl_staybook-dev(3b37618b-…)", container: gateway)`
(pod `gateway-78f9955477-qcmzl`, à côté de l'ancien `gateway-7dfd77b7f6-68vjc` toujours `1/1 Running`).

Comparaison : dans le Deployment, `securityContext: {}` (vide) ; dans le pod, `securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}` et, sur le conteneur, `allowPrivilegeEscalation: false`.

C'est le **kubelet** qui refuse : au démarrage du conteneur, il constate que le pod exige `runAsNonRoot: true` alors que l'image `staybook-gateway:v1` (basée sur `node:20-alpine`, sans `USER`) tourne en UID 0.

Le `securityContext` du **pod** contient `runAsNonRoot: true`, `seccompProfile: RuntimeDefault` (et `allowPrivilegeEscalation: false` sur le conteneur), alors que le **Deployment** n'en contient pas. C'est **Kyverno** qui l'a ajouté, via la MutatingPolicy **`harden-pods`**, **à l'admission du pod** (pas dans le Deployment, ce qui évite qu'Argo CD voie un écart avec Git).

Le site répond encore (`200`) : le rolling update garde l'**ancien pod** gateway (créé avant la mutation, donc sans `runAsNonRoot`) tant que le nouveau n'est pas prêt.

### Question 25
Non : la plateforme peut **imposer** « pas de root » (et refuser ce qui ne respecte pas), mais elle ne peut pas rendre une image **compatible** non-root : ports > 1024, droits sur les fichiers et répertoires, `USER` numérique, répertoire de données accessible… Ce travail revient aux **développeurs** (ceux qui écrivent le Dockerfile et connaissent l'application).

Partage des responsabilités :
- **Équipe plateforme** : définit les règles (policy as code), les déploie, fournit des valeurs par défaut sûres (mutation), des messages clairs, de la documentation, des images de base durcies, et gère les exceptions ;
- **Développeurs** : construisent des images qui respectent ces règles (non-root, à jour, versions explicites, ressources déclarées) et adaptent leurs manifests.
La plateforme fixe le cadre et le contrôle ; les développeurs rendent leurs applications conformes.

### Question 26
Le bloc `on:` du workflow `front.yml` ne déclenche le pipeline que pour des changements dans **`front/**`**, `.trivyignore` ou le workflow lui-même. Le push modifiait `gateway/`, `hotels-service/`… → **aucun workflow** ne correspond.

Vérifié : `gh run list` n'affiche aucun nouveau run après le commit « fix: services Node en non-root (USER 1000, Node 24) » ; les images v2 ont été construites par `./build-images.sh ../staybook-src v2` et chargées dans kind. Après déploiement : `kubectl -n staybook-dev exec deploy/gateway -- id` → `uid=1000(node) gid=1000(node)` ; `kubectl -n staybook-dev exec postgres-hotels-0 -- id` → `uid=70(postgres) gid=70(postgres)` ; après redémarrage des fronts, `kubectl get policyreport -A | awk 'NR==1 || $6 != "0"'` n'affiche plus que l'en-tête.

Ce n'est **pas satisfaisant** : les images v2 ont été construites sur un poste de développeur, **sans scan, sans SBOM, sans signature**, et sans traçabilité (impossible de prouver d'où elles viennent). Il faudrait donner aux quatre services le même pipeline que le front : un workflow (par exemple avec une **matrice** `strategy.matrix.service`) qui, pour chaque service, scanne le Dockerfile et les secrets, construit, scanne l'image, publie sur ghcr.io, produit le SBOM, signe et met à jour le dépôt GitOps — et commiter un `package-lock.json` avec `npm ci` pour des builds reproductibles et scannables.

### Question 27
- **`runAsUser: 70`** (+ `runAsGroup`, `fsGroup: 70`) : PostgreSQL démarre directement sous l'utilisateur **postgres** (UID 70 dans l'image Alpine) au lieu de root ; `fsGroup` donne au groupe 70 les droits sur le volume monté ;
- **`PGDATA=/var/lib/postgresql/data/pgdata`** : les données sont placées dans un **sous-dossier** du volume, que l'utilisateur postgres peut créer lui-même (la racine du volume appartient à root, et l'image ne peut plus faire `chown` puisqu'elle ne démarre plus en root) ;
- **`resources`** (requests cpu/mémoire, limite mémoire) : exigé par la règle `require-requests-limits` ; le scheduler place correctement le pod, et une fuite mémoire ne peut pas emporter le nœud.

Avec un nouveau répertoire de données (`pgdata` vide), PostgreSQL a **réinitialisé une base neuve** (en rejouant le script d'initialisation) : les **réservations créées précédemment ne sont plus visibles** (les anciens fichiers restent dans la racine du volume, mais ne sont plus utilisés).

Sur une vraie base, il aurait fallu **sauvegarder** (`pg_dump`) avant, puis **restaurer** (`pg_restore`/`psql`) après — ou migrer les fichiers existants (déplacer les données dans `pgdata` et faire un `chown 70:70`, via un Job / initContainer) — après avoir testé la procédure hors production.

### Question 28
1. `kubectl -n staybook-dev run test-latest --image=nginx:latest` → **refusée**. Règles violées :
   - **disallow-latest-tag** : « Le tag « latest » est interdit : donnez une version précise. »
   - **require-requests-limits** : « Chaque conteneur doit déclarer resources.requests.cpu et resources.requests.memory. »
   - (`require-run-as-nonroot` passe : la mutation `harden-pods` a ajouté `runAsNonRoot` et `allowPrivilegeEscalation: false` **avant** la validation.)
2. `kubectl -n staybook-dev create deployment test-sans-limites --image=nginx:1.31` → **refusée** par **require-requests-limits** seule (vérifiée **sur le Deployment** grâce à l'autogen : le Deployment n'est même pas créé). `disallow-latest-tag` passe (tag `1.31`), `require-run-as-nonroot` ne s'applique pas aux Deployments.
3. `kubectl -n default run test-ailleurs --image=nginx:latest` → **acceptée** (`pod/test-ailleurs created`) : le namespace `default` n'est pas dans le `namespaceSelector` des règles (seulement `staybook-dev` et `staybook-prod`).

Messages exacts :

```
$ kubectl -n staybook-dev run test-latest --image=nginx:latest
Error from server: admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-requests-limits failed: Chaque conteneur doit déclarer resources.requests.cpu et resources.requests.memory.; Policy disallow-latest-tag failed: Le tag « latest » est interdit : donnez une version précise.

$ kubectl -n staybook-dev create deployment test-sans-limites --image=nginx:1.31
error: failed to create deployment: admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-requests-limits failed: Chaque conteneur doit déclarer resources.requests.cpu et resources.requests.memory.

$ kubectl -n default run test-ailleurs --image=nginx:latest
pod/test-ailleurs created
```

Le nom du webhook `vpol.validate.kyverno.svc-fail` rappelle la question 20 : *fail* = `failurePolicy: Fail` (si Kyverno ne répond pas, la requête est refusée).

Les messages en français, qui disent quoi faire, ont été écrits par **l'équipe plateforme** (nous, ici : champ `message` des règles). C'est important : le développeur qui reçoit le refus comprend **immédiatement** ce qui ne va pas et comment corriger, sans devoir lire la règle ni demander à l'équipe plateforme. Un refus incompréhensible pousse à contourner la règle.

### Question 29
- **Pod Security Admission (PSA)** : contrôleur intégré à Kubernetes ; on pose un label sur le namespace (`pod-security.kubernetes.io/enforce: restricted`, ou `baseline`, `privileged`) et il applique l'un des **trois profils fixes** des Pod Security Standards (modes enforce, audit, warn). Simple, mais non personnalisable.
- **ValidatingAdmissionPolicy (VAP)** : règles de validation natives écrites en **CEL**, évaluées directement par l'API server (pas de webhook), avec un binding qui choisit les ressources ciblées. Uniquement de la validation.

Ce que Kyverno apporte en plus (vu dans cette partie) :
1. la **mutation** (`MutatingPolicy` `harden-pods` : ajouter le securityContext automatiquement) ;
2. la **vérification des signatures d'images** (`ImageValidatingPolicy`, cosign/Sigstore) ;
3. les **PolicyReports** et l'évaluation **en arrière-plan** de l'existant (mode Audit mesurable) ;
4. l'**autogen** (règles écrites pour les pods appliquées aux Deployments/StatefulSets) ;
5. une **CLI** qui rejoue les mêmes règles hors cluster (partie 4) ;
(+ génération de ressources, nettoyage, exceptions).

---

### Question 30
Les trois vérifications de `policy-check.yml` :
1. **Rendu Kustomize** de `overlays/dev` et `overlays/prod` (`kubectl kustomize`) : un YAML ou un overlay cassé s'arrête ici ;
2. **Règles Kyverno hors cluster** (`kyverno-cli apply`) ;
3. **Scan Trivy** des manifests rendus (`trivy config`, informatif).

La deuxième s'applique aux fichiers **`rendu/dev.yaml` et `rendu/prod.yaml`**, produits par l'étape 1 (`kubectl kustomize overlays/<env>`), c'est-à-dire exactement ce qu'Argo CD enverrait au cluster. Les règles utilisées sont celles du dossier `policies/` (sauf l'`ImageValidatingPolicy`, qui a besoin du registre). Sur `main`, le run est vert : `overlays/dev : 16 objets`, `overlays/prod : 16 objets`, puis pour chaque environnement `Applying 4 policy rule(s) to 16 resource(s)... pass: 12, fail: 0` (les 3 ValidatingPolicy + la MutatingPolicy `harden-pods`).

Il est essentiel que ce soient les fichiers de `policies/` **du dépôt** : ce sont **les mêmes** que ceux qu'Argo CD déploie dans le cluster (une seule source de vérité). Une copie finirait par diverger : la PR passerait alors que le cluster refuserait (ou l'inverse). Et une modification de règle dans une PR est testée **par cette même PR**.

### Question 31
Le contrôle échoue avec le message **« Le tag « latest » est interdit : donnez une version précise. »** de la règle `disallow-latest-tag`, pour le **Deployment `front`** (namespace `staybook-prod`, grâce à l'autogen) du rendu `prod.yaml`.
Log de la PR #2 (run `46703600636`, groupe « Kyverno — prod » ; le groupe dev, lui, passe : `pass: 12, fail: 0`) :

```
Applying 4 policy rule(s) to 16 resource(s)...
policy disallow-latest-tag -> resource staybook-prod/Deployment/front failed:
1 - validation Le tag « latest » est interdit : donnez une version précise.

pass: 11, fail: 1, warn: 0, error: 0, skip: 0
##[error]Process completed with exit code 1.
```

`gh pr checks 2` : `Rendu Kustomize, règles Kyverno, scan Trivy  fail`. La PR a été **fermée sans fusion** (avec un commentaire expliquant le refus) et la branche `test-latest` supprimée, localement et sur GitHub.

- Au **TP 2** : l'erreur n'aurait été détectée **nulle part** → `latest` serait arrivé en production (on l'aurait découvert lors d'un incident ou d'un rollback impossible).
- En **partie 3.6** : détectée **par le cluster**, **après la fusion** → Argo CD affiche une sync en échec, le dépôt `main` est déjà faux, il faut une nouvelle PR pour réparer.
- Maintenant : détectée **dans la pull request**, **avant la fusion**.

Du plus coûteux au moins coûteux : **TP 2 (en production)** > **3.6 (dans le cluster, après fusion)** > **4.2 (dans la PR)**.

**Shift left** : sur une frise du cycle de livraison (code → PR → CI → déploiement → production, de gauche à droite), on déplace les contrôles **vers la gauche**, le plus tôt possible : une erreur détectée tôt coûte moins cher à corriger (moins de monde impacté, contexte encore frais, pas d'incident).

### Question 32
Il faut une **règle de protection de branche** (ou un *ruleset*) sur `main` avec **« Require status checks to pass before merging »**, en sélectionnant le check **`policy-check`** (« Rendu Kustomize, règles Kyverno, scan Trivy ») — et « Require branches to be up to date before merging ».

À activer sur `main` du dépôt `staybook-gitops` pour qu'aucun changement n'arrive en prod sans relecture ni contrôle :
- **Require a pull request before merging** (pas de push direct sur `main`) ;
- **Require approvals** (au moins 1 relecteur), **Dismiss stale approvals** quand de nouveaux commits arrivent ;
- **Require review from Code Owners** + fichier **`CODEOWNERS`** (ex. `argocd/`, `policies/`, `overlays/prod/` → équipe plateforme / responsables) ;
- **Require status checks to pass** : `policy-check` ;
- **Require conversation resolution** ;
- **Do not allow bypassing the above settings** (s'applique aussi aux administrateurs), **bloquer force-push et suppression** de la branche ;
- éventuellement **Require signed commits** et **Require linear history**.
Exception à prévoir : le commit de la CI dans `overlays/dev` (bot autorisé à contourner, ou PR automatique), sinon la CI ne pourra plus déployer en dev.

---

## Étape 4 — Prouver d'où vient une image

### Question 33
Image vérifiée : `ghcr.io/pochetalex/staybook-front:sha-3cbb6e6` (tag lu dans `overlays/dev`).

La **première** commande (identité `https://github.com/PochetAlex/staybook-src/.github/workflows/front.yml@refs/heads/main`) réussit (code retour 0) :

```
Verification for ghcr.io/pochetalex/staybook-front:sha-3cbb6e6 --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - Existence of the claims in the transparency log was verified offline
  - The code-signing certificate was verified using trusted certificate authority certificates

[{"critical":{"identity":{"docker-reference":"ghcr.io/pochetalex/staybook-front:sha-3cbb6e6"},"image":{"docker-manifest-digest":"sha256:0f77ae91b9a5af631c8df85d61bf10383ea2f66476be7d369826cde60100192f"},"type":"https://sigstore.dev/cosign/sign/v1"},"optional":{}}]
```

(On retrouve l'empreinte `sha256:0f77ae91…`, celle du tag `sha256-0f77ae91…` vu dans Packages à la question 14.)

La **seconde** (identité `https://github.com/attaquant/…`) échoue :

```
Error: no matching attestations: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value "https://github.com/attaquant/staybook-src/.github/workflows/front.yml@refs/heads/main", got "https://github.com/PochetAlex/staybook-src/.github/workflows/front.yml@refs/heads/main"
```

La signature est pourtant toujours là et cryptographiquement valide : c'est l'**identité** inscrite dans le certificat (le *SAN*) qui ne correspond pas à celle exigée.

On vérifie **par qui** l'image a été signée, pas seulement qu'elle est signée : la signature doit être valide **et** le certificat doit porter l'identité attendue (ce dépôt, ce fichier de workflow, cette branche, émis par GitHub Actions). Une signature « par n'importe qui » ne vaudrait rien : avec la signature sans clé, **n'importe qui** peut obtenir un certificat Sigstore pour sa propre identité (son compte GitHub, son propre workflow) et signer une image malveillante. Seule l'identité du signataire constitue une preuve d'origine.

### Question 34
**`id-token: write`** permet au job de demander à GitHub un **jeton OIDC** qui prouve son identité (« je suis le workflow `front.yml` du dépôt `PochetAlex/staybook-src`, branche `main`, commit X »). Cosign présente ce jeton à **Fulcio** (autorité de Sigstore), qui délivre un certificat de signature de 10 minutes à cette identité ; la signature est inscrite dans le journal public **Rekor**.

On signe l'**empreinte** (`sha256:…`, `@${{ steps.push.outputs.digest }}`) et non le tag car un **tag est mobile** : on peut le réécrire pour qu'il pointe vers une autre image. Signer un tag ne prouverait rien sur le contenu. L'empreinte est le hash du contenu : immuable, elle désigne exactement l'image construite et scannée.

La **clé privée** est **éphémère** : générée en mémoire sur le runner pour cette signature, elle est jetée aussitôt (le certificat expire en 10 minutes). Il n'y a **aucune clé à stocker ni à protéger**. Ce qu'il faut protéger, c'est l'**identité** : le dépôt, le workflow et la branche `main` (droits d'écriture, branch protection, revue du workflow), car quiconque peut modifier `front.yml` sur `main` peut signer en son nom — et côté Sigstore/GitHub, la sécurité de leur infrastructure (Fulcio, Rekor, émetteur OIDC).

### Question 35
Les deux validations :
1. **Provenance du registre** : le conteneur `front` doit venir de `ghcr.io/pochetalex/staybook-front` (`startsWith`). Sans elle, un attaquant pourrait simplement utiliser une image **d'un autre registre** (Docker Hub, `staybook-front:v1` local…) : elle ne correspondrait pas au `glob` de `matchImageReferences`, donc ne serait **pas vérifiée du tout**, et passerait.
2. **Signature** : chaque image correspondant au glob doit porter **au moins une signature valide** de l'attestor `pipeline` (certificat émis par GitHub Actions pour `front.yml@refs/heads/main` de notre `staybook-src`, inscrit dans Rekor).

La règle ne vise que **`staybook-prod`** car la dev doit rester un espace d'essai : images construites localement (`build-images.sh`), tests, itérations rapides. C'est en prod que la garantie d'origine est indispensable ; et la vérification est coûteuse (appels au registre et à Sigstore à chaque pod).

### Question 36
1. `front=staybook-front:v1` en prod → **refusée** par la **validation 1** : « En prod, le front doit venir de ghcr.io/pochetalex/staybook-front. »
2. `front=ghcr.io/pochetalex/staybook-front:sha-50cb92a` en prod → **refusée** par la **validation 2** (bon registre, mais image publiée par la CI du TP 2, **avant** l'ajout de la signature) : « Image du front non signée par le pipeline front.yml de staybook-src : refusée en prod. »
3. `front=staybook-front:v2` en **dev** → **acceptée** (la règle ne vise que `staybook-prod` ; les autres règles passent : tag explicite, ressources déclarées, mutation non-root).

Messages exacts (le tag du TP 2 est `sha-50cb92a`, retrouvé avec `git log --oneline | grep 'ci(dev)'`) :

```
$ kubectl -n staybook-prod set image deploy/front front=staybook-front:v1 --dry-run=server
error: failed to patch image update to pod template: admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-front-signature" denied the request: Policy verify-front-signature failed: En prod, le front doit venir de ghcr.io/pochetalex/staybook-front.

$ kubectl -n staybook-prod set image deploy/front front=ghcr.io/pochetalex/staybook-front:sha-50cb92a --dry-run=server
error: failed to patch image update to pod template: admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-front-signature" denied the request: Policy verify-front-signature failed: Image du front non signée par le pipeline front.yml de staybook-src : refusée en prod.; verification details: image "ghcr.io/pochetalex/staybook-front:sha-50cb92a", attestor "pipeline": failed to verify cosign signatures: no signatures found

$ kubectl -n staybook-dev set image deploy/front front=staybook-front:v2 --dry-run=server
deployment.apps/front image updated (server dry run)
```

Remarque : le refus porte sur le **Deployment** (« failed to patch … pod template ») et non sur un pod : Kyverno a généré la règle équivalente pour les contrôleurs de pods (autogen), comme à la question 23.

Le rollback du TP 2 (retour à `v1`) **n'est plus possible** en prod. On ne peut revenir qu'à une **image signée par notre pipeline**, c'est-à-dire construite par la CI, **scannée** (passée la barrière Trivy), publiée sur notre registre — un tag `sha-…` produit depuis la partie 2.4. C'est une **garantie** plutôt qu'une contrainte : même en urgence, un rollback ne peut pas réintroduire une image non vérifiée (root, vulnérable, ou d'origine inconnue) ; tout ce qui tourne en prod a traversé la chaîne de contrôle.

### Question 37
Chaîne complète entre le `git push` (titre modifié dans `front/public/index.html`) et le nouveau titre sur http://localhost:8082 :

| # | Contrôle | Où il s'exécute | Ce qu'il arrête |
|---|----------|-----------------|-----------------|
| 1 | Actions épinglées par SHA + `permissions: {}` | CI des sources (staybook-src) | une action tierce compromise (tag déplacé) ; un job qui abuse de droits inutiles |
| 2 | `trivy config` sur le Dockerfile | CI des sources — job `securite-code` | un Dockerfile mal configuré (root, …) |
| 3 | `trivy fs --scanners secret` | CI des sources — job `securite-code` | un secret (token, clé, mot de passe) commité |
| 4 | Build local + `trivy image` barrière (HIGH/CRITICAL corrigeables, `.trivyignore` justifié) | CI des sources — job `build-scan-push` | une image vulnérable : elle n'est jamais publiée |
| 5 | SBOM CycloneDX | CI des sources | n'arrête rien : inventaire pour réagir vite à une future faille |
| 6 | Signature cosign sans clé de l'empreinte | CI des sources | n'arrête rien ici : produit la preuve d'origine vérifiée en 13 |
| 7 | `update-gitops` (token d'écriture limité au dépôt GitOps) | CI des sources → dépôt GitOps | — déploiement automatique en **dev** uniquement |
| 8 | Pull request de promotion prod + relecture (CODEOWNERS, branch protection) | GitHub, dépôt GitOps | un changement en prod non relu |
| 9 | `policy-check` : rendu Kustomize, Kyverno CLI, Trivy config | CI du dépôt GitOps | un manifest cassé ou violant les règles (`latest`, pas de ressources…) avant fusion |
| 10 | AppProject `staybook-prod` | Argo CD (cluster) | un déploiement vers une source ou un namespace non autorisés |
| 11 | Mutation `harden-pods` | Kyverno, admission (cluster) | n'arrête rien : ajoute `runAsNonRoot`, `allowPrivilegeEscalation: false`, seccomp |
| 12 | `disallow-latest-tag`, `require-requests-limits`, `require-run-as-nonroot` (Deny) | Kyverno, admission (cluster) | tout pod non conforme, quel que soit l'expéditeur (Argo CD ou `kubectl` à la main) |
| 13 | `verify-front-signature` | Kyverno, admission (cluster, prod) | une image du front d'un autre registre ou non signée par notre pipeline |
| 14 | Kubelet (`runAsNonRoot`) | nœud | une image qui démarrerait réellement en root |
| 15 | Readiness probe + rolling update | cluster | une version qui ne répond pas : l'ancienne reste servie |

Livraison réelle effectuée : commit « feat(front): titre StayBook v3 — sécurisé » dans `staybook-src` → pipeline vert (3 jobs) → commit CI `2e73f0b ci(dev): front sha-4fa9f09` → titre visible sur 8081 → pull request #3 `promote(prod): front sha-4fa9f09`, contrôle `policy-check` **pass**, fusionnée (`bdd84fd`) → Argo CD synchronise `staybook-prod`, Kyverno vérifie la signature à la création des deux nouveaux pods → `<title>StayBook v3 — sécurisé</title>` sur http://localhost:8082.

Par rapport au TP 2 (push → CI build & push → commit `overlays/dev` → Argo CD dev ; PR → prod), chaque étape est désormais accompagnée d'un contrôle, de la CI des sources jusqu'au démarrage du conteneur.
