#!/usr/bin/env bash
R=/tmp/ps-rig/matrix-run.sh
$R teraplane tcp up   1500 8
$R teraplane tcp down 1500 8
$R teraplane udp up   1200 8
$R teraplane udp up   148  8
$R teraplane udp up   148  32
$R teraplane udp down 1200 8
$R teraplane udp down 148  8
