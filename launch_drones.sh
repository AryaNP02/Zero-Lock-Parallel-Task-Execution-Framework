#!/bin/bash
# =====================================================================
# Drone Swarm Launcher (Konsole-Only Version)
# Launches Verifier + Multiple Drones as tabs in one Konsole window.
# Includes automatic port cleanup and graceful shutdown.
# =====================================================================

if [ $# -eq 0 ]; then
    echo "Usage: ./launch_drones.sh <number_of_drones>"
    echo "Example: ./launch_drones.sh 5"
    exit 1
fi

NUM_DRONES=$1
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PYTHON_SCRIPT="drone_swarm.py"

# =====================================================================
# Function: Kill any process occupying drone-related ports
# =====================================================================
kill_ports() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S IST')] Freeing old drone ports..."
    
    # Common TCP/UDP port ranges used by swarm
    for port in {5000..5099} {6000..6099} {7000..7099} {8000..8099}; do
        fuser -k "$port"/tcp 2>/dev/null
        fuser -k "$port"/udp 2>/dev/null
    done

    echo "[$(date '+%H:%M:%S IST')] Ports freed successfully."
}

# =====================================================================
# Graceful exit on Ctrl+C or kill signal
# =====================================================================
trap 'echo ""; echo "[$(date "+%H:%M:%S IST")] Shutting down swarm..."; kill_ports; echo "Clean exit. Jai Hind!"; exit 0' INT TERM

# =====================================================================
# Konsole Launch Function
# =====================================================================
launch_konsole() {
    if ! command -v konsole &> /dev/null; then
        echo "Error: Konsole not found."
        echo "Install it using: sudo apt install konsole"
        exit 1
    fi

    # Free old ports before starting
    kill_ports

    echo ""
    echo "============================================================"
    echo "🚀 Launching $NUM_DRONES drones + Verifier in Konsole (Tabs)"
    echo "============================================================"
    echo ""

    # --- Launch Verifier (Base Station) ---
    konsole \
        --nofork \
        -p tabtitle="Verifier" \
        -p WindowSize=1000x600 \
        -p Geometry=1000x600+100+100 \
        -e bash -c "cd '$SCRIPT_DIR' && ./venv/bin/python3 $PYTHON_SCRIPT base $NUM_DRONES; exec bash" &

    sleep 0.5  # Let Konsole register with DBus before adding tabs

    # --- Launch Drones (Drone 0 = Clerk) ---
    for i in $(seq 0 $(($NUM_DRONES - 1))); do
        TITLE="Drone_$i"
        echo "[$(date '+%H:%M:%S IST')] Starting $TITLE..."
        konsole --new-tab \
            -p tabtitle="$TITLE" \
            -e bash -c "cd '$SCRIPT_DIR' && ./venv/bin/python3 $PYTHON_SCRIPT $i $NUM_DRONES; exec bash" &
        sleep 0.3
    done

    echo ""
    echo "============================================================"
    echo "✓ Verifier + All drones launched successfully!"
    echo "============================================================"
    echo ""
    echo "Instructions:"
    echo "1. Wait for all drones to show 'READY FOR FLIGHT'"
    echo "2. Switch to any drone tab and type: emergency <message>"
    echo "3. Observe the P2P signing flow:"
    echo "   - Drones generate partial signatures"
    echo "   - Clerk aggregates them"
    echo "   - Verifier independently verifies"
    echo ""
    echo "Example: emergency HELP: Person found at 37.24N 127.08E"
    echo ""
    echo "Press Ctrl+C here to terminate all processes safely."
    echo ""

    # Keep script alive to handle cleanup on Ctrl+C
    wait
}

# =====================================================================
# Main Call
# =====================================================================
launch_konsole
