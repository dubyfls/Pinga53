// SPDX-License-Identifier: AGPL-3.0-only
// Pinga53 — Nèg Mawon (Le Marron Inconnu, Champ de Mars, Port-au-Prince): the
// kneeling maroon sounding the conch, the broken chain at his ankle. Rendered
// as a duotone of the monument in the console palette with a signal-green rim.
// Decorative, aria-hidden. The motif: sound the alarm before the harm; freedom
// on hardware you own.
import negmawon from "../assets/negmawon.png";

export default function NegMawonBg() {
  return <img className="negmawon" src={negmawon} alt="" aria-hidden="true" draggable={false} />;
}
