#!/usr/bin/env bash
R=/tmp/ps-rig/matrix-run.sh
$R stock tcp up   1500 8
$R stock tcp down 1500 8
$R stock udp up   1200 8
$R stock udp up   148  8
$R stock udp up   148  32
$R stock udp down 1200 8
$R stock udp down 148  8
