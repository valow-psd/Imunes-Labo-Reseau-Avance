#!/bin/sh
# Démonte /tmp/5MMRAS de tous les nœuds, et les boîtes de bob de son poste.
# À lancer en root, sur votre poste, AVANT Experiment -> Terminate dans IMUNES.

mount -p | awk '$2 ~ /\/tmp\/5MMRAS$/ || $2 ~ /\/var\/5MMRAS\/boites$/ { print $2 }' | while read m; do
  umount "$m" && echo "démonté : $m"
done
echo "✓ Vous pouvez maintenant arrêter l'expérience (Experiment -> Terminate)."
