#!/bin/bash
# Lanzador de KeyVault - gestor de contraseñas
# Arranca el servidor local si no está activo y abre la app en el navegador

APP_DIR="/home/manuel/apps/gestor-contrasenas"
PUERTO=8080

# ¿El puerto ya está en uso (servidor ya corriendo)?
if ! curl -s -o /dev/null --max-time 2 "http://localhost:$PUERTO"; then
    # Arrancar el servidor en segundo plano
    cd "$APP_DIR" && nohup python3 -m http.server $PUERTO --directory "$APP_DIR" >/dev/null 2>&1 &
    sleep 2
fi

# Abrir la app en el navegador (modo app para que parezca una aplicación)
nohup google-chrome --app="http://localhost:$PUERTO" >/dev/null 2>&1 &
