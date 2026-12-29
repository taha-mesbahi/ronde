//! The catalogue of what programs do: how serious each act is, its name and what it means.
//! The rules that recognise them are in `behaviour`.
use crate::round::Severity;
use crate::text::{Both, both};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Behaviour {
    /// A window made by a script asks for a password.
    FakePassword,
    /// A tool tries a password against the Mac.
    PasswordGuess,
    /// A tool takes passwords out of the keychain.
    KeychainTheft,
    /// One program reads the secrets of several others.
    SecretTheft,
    /// A command decodes hidden code and runs it at once.
    HiddenCode,
    /// A shell takes its orders from another computer.
    RemoteControl,
    /// A program uses this Mac to make money for somebody else.
    Miner,
    /// A program was forced to load foreign code.
    Injection,
    /// A tool makes this Mac trust another authority for secure websites.
    Certificate,
    /// A command adds itself to what starts with the Mac.
    HiddenStart,
    /// A tool opens the list of permissions of this Mac.
    PermissionTheft,
    /// A program talks to a server known for attacks.
    KnownServer,
    /// A tool turns a protection of macOS off.
    DefenceOff,
    /// An anonymous program, in an odd place, talks to the internet.
    OddTalker,
    /// A program the owner blocked was started.
    Blocked,
    /// A program opened a trap: passwords that do not exist, in an app this Mac does not have.
    Trap,
    /// A command fetches something from a site known for attacks.
    KnownSite,
    /// A command deletes or stops the copies that macOS keeps.
    BackupLoss,
    /// Several doubtful acts in a row.
    Chain,
    /// A command ends the part of macOS that tells what was added to the startup.
    Silence,
    /// A program closes the owner's apps again and again, until they give in.
    Lockout,
    /// A script is read straight from the internet, without ever being a file.
    RemoteScript,
    /// An app has the name of a wallet, but nobody answers for it.
    FalseApp,
    /// A command unmarks an anonymous program in an odd place, then starts it.
    Dropper,
    /// A command takes away the mark that makes macOS check a downloaded program.
    MarkRemoval,
    /// A command fetches something from a bare number instead of a named site.
    BareAddress,
    /// A command sends a file away.
    Upload,
}

impl Behaviour {
    pub fn severity(self) -> Severity {
        match self {
            Behaviour::DefenceOff
            | Behaviour::Injection
            | Behaviour::Certificate
            | Behaviour::HiddenStart
            | Behaviour::BackupLoss
            | Behaviour::Silence
            | Behaviour::Dropper
            | Behaviour::PermissionTheft => Severity::Review,
            Behaviour::Blocked | Behaviour::OddTalker => Severity::Info,
            _ if self.is_minor() => Severity::Info,
            _ => Severity::Urgent,
        }
    }

    /// Too common to be reported alone. It only counts beside something else.
    pub fn is_minor(self) -> bool {
        matches!(self, Behaviour::MarkRemoval | Behaviour::BareAddress | Behaviour::Upload)
    }

    /// The others may also be honest, so they are only reported.
    pub fn is_paused(self) -> bool {
        self == Behaviour::Blocked || (self.severity() == Severity::Urgent && self != Behaviour::HiddenCode)
    }

    pub fn is_about_passwords(self) -> bool {
        matches!(
            self,
            Behaviour::FakePassword
                | Behaviour::PasswordGuess
                | Behaviour::KeychainTheft
                | Behaviour::SecretTheft
                | Behaviour::Trap
                | Behaviour::Chain
                | Behaviour::Lockout
                | Behaviour::RemoteScript
                | Behaviour::FalseApp
        )
    }

    /// The name specialists give to this step, in the public MITRE ATT&CK catalogue.
    pub fn technique(self) -> Option<&'static str> {
        Some(match self {
            Behaviour::FakePassword | Behaviour::PasswordGuess => "T1056.002",
            Behaviour::KeychainTheft => "T1555.001",
            Behaviour::SecretTheft => "T1555.003",
            Behaviour::HiddenCode => "T1140",
            Behaviour::RemoteControl => "T1059.004",
            Behaviour::Miner => "T1496",
            Behaviour::Injection => "T1574.006",
            Behaviour::Certificate => "T1553.004",
            Behaviour::HiddenStart => "T1547",
            Behaviour::PermissionTheft => "T1005",
            Behaviour::DefenceOff => "T1553.001",
            Behaviour::KnownServer | Behaviour::OddTalker => "T1071",
            Behaviour::Trap => "T1555.003",
            Behaviour::KnownSite | Behaviour::BareAddress => "T1105",
            Behaviour::BackupLoss => "T1490",
            Behaviour::MarkRemoval => "T1553.001",
            Behaviour::Upload => "T1041",
            Behaviour::Silence => "T1562.001",
            Behaviour::Lockout => "T1489",
            Behaviour::RemoteScript => "T1059.002",
            Behaviour::FalseApp => "T1036.005",
            Behaviour::Dropper => "T1204.002",
            Behaviour::Blocked | Behaviour::Chain => return None,
        })
    }

    pub fn title(self) -> Both {
        match self {
            Behaviour::FakePassword => both("A script asks for your password", "Un script demande votre mot de passe"),
            Behaviour::PasswordGuess => both("A tool is testing a password", "Un outil teste un mot de passe"),
            Behaviour::KeychainTheft => {
                both("A tool reads passwords in your keychain", "Un outil lit des mots de passe dans votre trousseau")
            }
            Behaviour::SecretTheft => {
                both("A program reads the secrets of several apps", "Un programme lit les secrets de plusieurs apps")
            }
            Behaviour::HiddenCode => both("A command runs hidden code", "Une commande exécute du code caché"),
            Behaviour::RemoteControl => {
                both("Someone may be controlling this Mac", "Quelqu'un contrôle peut-être ce Mac à distance")
            }
            Behaviour::Miner => both("A program is mining cryptocurrency", "Un programme fabrique de la cryptomonnaie"),
            Behaviour::Injection => {
                both("Foreign code was loaded into a program", "Du code étranger a été chargé dans un programme")
            }
            Behaviour::Certificate => both(
                "A new authority for secure sites is being added",
                "Une nouvelle autorité pour les sites sécurisés est ajoutée",
            ),
            Behaviour::HiddenStart => {
                both("A command adds something at startup", "Une commande ajoute quelque chose au démarrage")
            }
            Behaviour::PermissionTheft => {
                both("A tool opens the list of permissions", "Un outil ouvre la liste des autorisations")
            }
            Behaviour::KnownServer => {
                both("A program talks to a dangerous server", "Un programme parle à un serveur dangereux")
            }
            Behaviour::DefenceOff => both(
                "A protection of this Mac is being turned off",
                "Une protection de ce Mac est en train d'être coupée",
            ),
            Behaviour::OddTalker => {
                both("An anonymous program uses the internet", "Un programme anonyme utilise internet")
            }
            Behaviour::Blocked => {
                both("A program you blocked was paused", "Un programme que vous bloquez a été mis en pause")
            }
            Behaviour::Trap => {
                both("A program fell into a password trap", "Un programme est tombé dans un piège à mots de passe")
            }
            Behaviour::KnownSite => {
                both("A command contacts a dangerous site", "Une commande contacte un site dangereux")
            }
            Behaviour::BackupLoss => {
                both("Backup copies are being deleted or stopped", "Des sauvegardes sont supprimées ou arrêtées")
            }
            Behaviour::Chain => both("Several suspicious acts in a row", "Plusieurs gestes suspects à la suite"),
            Behaviour::MarkRemoval => both(
                "A command hides a file from macOS checks",
                "Une commande soustrait un fichier aux contrôles de macOS",
            ),
            Behaviour::BareAddress => {
                both("A command contacts a site without a name", "Une commande contacte un site sans nom")
            }
            Behaviour::Upload => both("A command sends a file away", "Une commande envoie un fichier"),
            Behaviour::Silence => {
                both("The alerts of macOS are being silenced", "Les alertes de macOS sont en train d'être coupées")
            }
            Behaviour::Lockout => both("A program keeps closing your apps", "Un programme ferme vos apps sans arrêt"),
            Behaviour::RemoteScript => {
                both("A script comes straight from the internet", "Un script arrive tout droit d'internet")
            }
            Behaviour::FalseApp => both("An app imitates a wallet", "Une app imite un portefeuille"),
            Behaviour::Dropper => {
                both("A command started an anonymous program", "Une commande a lancé un programme anonyme")
            }
        }
    }

    pub fn meaning(self) -> Both {
        match self {
            Behaviour::FakePassword => both(
                "macOS never asks for your password through a script. Thieves draw such a window to steal it.",
                "macOS ne demande jamais votre mot de passe par un script. Les voleurs dessinent une fenêtre de ce genre pour vous le prendre.",
            ),
            Behaviour::PasswordGuess => both(
                "It checks whether a password opens this Mac. Malware does this right after stealing it, to be sure it works.",
                "Il vérifie si un mot de passe ouvre ce Mac. Les logiciels malveillants font cela juste après l'avoir volé, pour être sûrs qu'il marche.",
            ),
            Behaviour::KeychainTheft => both(
                "The keychain holds your passwords and the key that protects those of your browser. Honest apps read their own entry without this tool.",
                "Le trousseau contient vos mots de passe et la clé qui protège ceux de votre navigateur. Les apps honnêtes lisent leur propre entrée sans passer par cet outil.",
            ),
            Behaviour::SecretTheft => both(
                "Passwords, cookies or wallets of several apps were opened by one program. Thieves do this, and so do some backup tools.",
                "Les mots de passe, cookies ou portefeuilles de plusieurs apps ont été ouverts par un seul programme. Les voleurs font cela, certains outils de sauvegarde aussi.",
            ),
            Behaviour::HiddenCode => both(
                "The real instructions are scrambled so that nobody can read them before they run.",
                "Les vraies instructions sont brouillées pour que personne ne puisse les lire avant qu'elles s'exécutent.",
            ),
            Behaviour::RemoteControl => both(
                "This command connects a terminal to another computer, which can then type anything on your Mac. Attackers use this; security testers too.",
                "Cette commande relie un terminal à un autre ordinateur, qui peut alors taper n'importe quoi sur votre Mac. Les attaquants l'utilisent, les testeurs en sécurité aussi.",
            ),
            Behaviour::Miner => both(
                "It uses your processor and your electricity to make money for whoever installed it. The Mac gets hot and slow.",
                "Il utilise votre processeur et votre électricité pour enrichir celui qui l'a installé. Le Mac chauffe et ralentit.",
            ),
            Behaviour::Injection => both(
                "The program was told to load a library from a folder anybody can change. Developer tools do this, and so does spyware that hides inside an honest app.",
                "On a demandé au programme de charger une bibliothèque depuis un dossier modifiable par tous. Les outils de développement font cela, les logiciels espions qui se cachent dans une app honnête aussi.",
            ),
            Behaviour::Certificate => both(
                "With it, whoever owns this certificate can read and change the secure pages you visit. Adware uses this to add its ads; companies and developers use it too.",
                "Avec lui, son propriétaire peut lire et modifier les pages sécurisées que vous visitez. Les publiciels s'en servent pour ajouter leurs annonces ; les entreprises et les développeurs aussi.",
            ),
            Behaviour::HiddenStart => both(
                "Apps normally ask macOS to start with the Mac. Going through a command is unusual, and is a habit of malware.",
                "Les apps demandent normalement à macOS de démarrer avec le Mac. Passer par une commande est inhabituel, et c'est une habitude des logiciels malveillants.",
            ),
            Behaviour::PermissionTheft => both(
                "macOS keeps in this file which apps may use the camera, the microphone or your documents. Malware reads or changes it to help itself.",
                "macOS garde dans ce fichier quelles apps peuvent utiliser la caméra, le micro ou vos documents. Les logiciels malveillants le lisent ou le modifient pour se servir.",
            ),
            Behaviour::KnownServer => both(
                "The address is on a list of servers used by attackers: the public list Ronde keeps up to date, or one you added.",
                "L'adresse est sur une liste de serveurs utilisés par des attaquants : la liste publique que Ronde tient à jour, ou une liste que vous avez ajoutée.",
            ),
            Behaviour::DefenceOff => both(
                "Malware weakens the Mac before going further. Some guides also ask for this to install an app: it is rarely a good idea.",
                "Les logiciels malveillants affaiblissent le Mac avant d'aller plus loin. Certains guides le demandent aussi pour installer une app : c'est rarement une bonne idée.",
            ),
            Behaviour::OddTalker => both(
                "Nobody signed this program, it sits in a hidden, temporary or shared folder, and it is connected to the internet.",
                "Personne n'a signé ce programme, il est dans un dossier caché, temporaire ou partagé, et il est connecté à internet.",
            ),
            Behaviour::Blocked => both(
                "You asked Ronde to block it. It is paused each time it starts, so it can neither work nor use the internet.",
                "Vous avez demandé à Ronde de le bloquer. Il est mis en pause à chaque démarrage : il ne peut ni travailler ni utiliser internet.",
            ),
            Behaviour::Trap => both(
                "Ronde keeps empty traps where thieves look for passwords and wallets, under the name of apps you do not have. No honest program has a reason to open them. This one did: it may have looked into your real apps too.",
                "Ronde pose des pièges vides là où les voleurs cherchent les mots de passe et les portefeuilles, au nom d'apps que vous n'avez pas. Aucun programme honnête n'a de raison de les ouvrir. Celui-ci l'a fait : il a peut-être aussi fouillé vos vraies apps.",
            ),
            Behaviour::KnownSite => both(
                "This site is on a public list of sites used to spread malware or to steal data.",
                "Ce site est sur une liste publique de sites qui répandent des logiciels malveillants ou volent des données.",
            ),
            Behaviour::BackupLoss => both(
                "Ransomware deletes the copies macOS keeps before it locks your documents. Some cleaning tools delete them too, to free space.",
                "Un rançongiciel supprime les copies que garde macOS avant de verrouiller vos documents. Certains outils de nettoyage les suppriment aussi, pour gagner de la place.",
            ),
            Behaviour::Chain => both(
                "Each of these acts can be honest alone. Done one after the other by the same script, they look like an attack.",
                "Chacun de ces gestes peut être honnête tout seul. Faits l'un après l'autre par le même script, ils ressemblent à une attaque.",
            ),
            Behaviour::MarkRemoval => both(
                "macOS marks what you download, and checks it when it opens. Without the mark, it checks nothing.",
                "macOS marque ce que vous téléchargez, et le contrôle à l'ouverture. Sans cette marque, il ne contrôle rien.",
            ),
            Behaviour::BareAddress => both(
                "Honest sites have a name. Attackers often use only a number, which costs nothing and changes fast.",
                "Les sites honnêtes ont un nom. Les attaquants n'utilisent souvent qu'un numéro, gratuit et vite remplacé.",
            ),
            Behaviour::Upload => both(
                "A file of this Mac is sent to another computer.",
                "Un fichier de ce Mac est envoyé vers un autre ordinateur.",
            ),
            Behaviour::Silence => both(
                "macOS warns you when something is added to what starts with your Mac. This command ends that warning just before it shows.",
                "macOS vous prévient quand quelque chose s'ajoute à ce qui démarre avec votre Mac. Cette commande arrête cet avertissement juste avant qu'il s'affiche.",
            ),
            Behaviour::Lockout => both(
                "It leaves you nothing but its own window, so that you type your password to be left alone. Do not type it: Ronde can end this program.",
                "Il ne vous laisse que sa propre fenêtre, pour que vous tapiez votre mot de passe afin d'avoir la paix. Ne le tapez pas : Ronde peut arrêter ce programme.",
            ),
            Behaviour::RemoteScript => both(
                "macOS is asked to run a script that never becomes a file, so that nothing can check it. Today's password thieves arrive this way.",
                "On demande à macOS d'exécuter un script qui ne devient jamais un fichier, pour que rien ne puisse le contrôler. Les voleurs de mots de passe arrivent ainsi en ce moment.",
            ),
            Behaviour::FalseApp => both(
                "The real one is signed by its maker, and this one is signed by nobody known. Thieves replace a wallet by a copy that asks for your recovery phrase. Do not type it.",
                "La vraie est signée par son éditeur, et celle-ci par personne de connu. Des voleurs remplacent un portefeuille par une copie qui demande votre phrase de récupération. Ne la tapez pas.",
            ),
            Behaviour::Dropper => both(
                "It took away the mark that makes macOS check a program, then started this program, which nobody signed, from a temporary or hidden folder.",
                "Elle a retiré la marque qui fait contrôler un programme par macOS, puis lancé ce programme, que personne n'a signé, depuis un dossier temporaire ou caché.",
            ),
        }
    }
}
