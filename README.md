oscam-smod
==========

This variant of oscam combines the benefits of
- the original oscam trunk (https://git.streamboard.info/common/oscam)
- Gorgone's modern interface
and
- oscam-emu (https://github.com/oscam-mirror/oscam-emu)
- auto-configuration for many cards incl. HD+, Sky DE, TivuSat, ...  (WITH_CARDLIST)

Branches
--------
- `oscam-smod-trunk-cak7`: Nagra CAK7 (Merlin) code exactly as in oscam trunk
- `oscam-smod-family-cak7`: Nagra CAK7 (Merlin) code from the family forum patch (`patches-ahead/0006-CAK7.patch`)

Updating from trunk
-------------------
oscam-smod follows trunk via the oscam-emu mirror, which carries the emulator on top of trunk:

    scripts/git-up.sh

Wiki
----
https://git.streamboard.info/common/oscam/-/wikis/home

License
-------
Licensed under the GNU General Public License. See [COPYING](COPYING) for details.
