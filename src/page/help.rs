//! What to do after a theft, in the right order. For someone who is afraid, and in a hurry.
use super::{Page, icon};
use maud::{Html, html};

const APPLE_ACCOUNT: &str = "https://support.apple.com/102560";
const GOOGLE: &str = "https://myaccount.google.com/device-activity";
const ERASE: &str = "https://support.apple.com/102664";
const FRANCE: &str = "https://17cyber.gouv.fr/";
const EUROPE: &str = "https://www.europol.europa.eu/report-a-crime/report-cybercrime-online";
const AMERICA: &str = "https://www.ic3.gov/";

/// Official pages the app may open from here.
pub const LINKS: [&str; 6] = [APPLE_ACCOUNT, GOOGLE, ERASE, FRANCE, EUROPE, AMERICA];

impl Page<'_> {
    pub fn help(self) -> Html {
        let link = |address: &str, label: &str| html! { a href=(address) { (label) (icon("outside")) } };
        let step = |title: &str, text: &str, more: Html| html! { li { div { h2 { (title) } p { (text) } (more) } } };
        html! {
            (self.head("help", self.words.help, self.say(
                "You typed your password in the wrong place, or opened a doubtful file? Do this, in this order.",
                "Vous avez tapé votre mot de passe au mauvais endroit, ou ouvert un fichier douteux ? Faites ceci, dans cet ordre.",
            )))
            ol.steps.help {
                (step(self.say("Cut the internet on this Mac", "Coupez internet sur ce Mac"),
                    self.say("Turn off Wi-Fi or unplug the cable. What has not been sent yet stays here.",
                        "Coupez le Wi-Fi ou débranchez le câble. Ce qui n'est pas encore parti reste ici."), html! {}))
                (step(self.say("Let Ronde do a round", "Laissez Ronde faire une ronde"),
                    self.say("Then end every program it paused that you do not know, and put dangerous files in quarantine. The internet can then come back.",
                        "Puis arrêtez chaque programme mis en pause que vous ne connaissez pas, et mettez les fichiers dangereux en quarantaine. Internet peut alors revenir."),
                    html! { p.actions { (self.round_button()) } }))
                (step(self.say("Change your passwords from another device", "Changez vos mots de passe depuis un autre appareil"),
                    self.say("Your phone will do. Start with your e-mail: it opens all your other accounts. Then your Apple Account, your bank, and the rest.",
                        "Votre téléphone suffit. Commencez par votre e-mail : il ouvre tous vos autres comptes. Puis votre compte Apple, votre banque, et le reste."),
                    html! { p.links { (link(APPLE_ACCOUNT, self.say("Apple's advice", "Les conseils d'Apple"))) } }))
                (step(self.say("Sign out everywhere", "Déconnectez-vous partout"),
                    self.say("A new password is not enough. Thieves also take the open sessions of your browser, which go on without any password. Look for “Sign out of all devices” in each account.",
                        "Un nouveau mot de passe ne suffit pas. Les voleurs prennent aussi les sessions ouvertes de votre navigateur, qui marchent sans mot de passe. Cherchez « Se déconnecter de tous les appareils » dans chaque compte."),
                    html! { p.links { (link(GOOGLE, self.say("Your devices at Google", "Vos appareils chez Google"))) } }))
                (step(self.say("Call your bank", "Appelez votre banque"),
                    self.say("Ask it to watch or block your cards. If you own cryptocurrency, move it to a new wallet, made on another device.",
                        "Demandez-lui de surveiller ou de bloquer vos cartes. Si vous avez des cryptomonnaies, déplacez-les vers un nouveau portefeuille, créé sur un autre appareil."), html! {}))
                (step(self.say("Report it", "Signalez-le"),
                    self.say("The police can help you, and your bank or insurer may ask for this report.",
                        "La police peut vous aider, et votre banque ou votre assurance peut demander ce signalement."),
                    html! {
                        p.links {
                            @if self.lang() == crate::text::Lang::Fr { (link(FRANCE, "17Cyber, en France")) }
                            (link(EUROPE, self.say("In the European Union", "Dans l'Union européenne")))
                            @if self.lang() == crate::text::Lang::En { (link(AMERICA, "In the United States")) }
                        }
                    }))
                (step(self.say("Still in doubt? Start afresh", "Encore un doute ? Repartez à neuf"),
                    self.say("Save your documents, erase this Mac, and install your apps again from their authors. Do not bring back apps from a backup.",
                        "Sauvegardez vos documents, effacez ce Mac, puis réinstallez vos apps depuis le site de leurs auteurs. Ne reprenez pas les apps d'une sauvegarde."),
                    html! { p.links { (link(ERASE, self.say("How to erase a Mac", "Comment effacer un Mac"))) } }))
            }
            aside.about {
                (icon("info"))
                p { (self.say(
                    "Ronde does none of this for you, and nobody at Ronde will ever call you. Someone who phones to “help” is another thief.",
                    "Ronde ne fait rien de tout cela à votre place, et personne ne vous appellera de la part de Ronde. Quelqu'un qui téléphone pour « aider » est un autre voleur.",
                )) }
            }
        }
    }
}
