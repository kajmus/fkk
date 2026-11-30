import os
import time

TEST_DIR = "/mnt/bpf_test"
TEST_FILE = os.path.join(TEST_DIR, "probe.txt")

def main():
    os.makedirs(TEST_DIR, exist_ok=True)
    pid = os.getpid()
    print(f"=== PID procesu testowego: {pid} ===")
    print(f"Ścieżka docelowa: {TEST_FILE}")
    input("Ustaw PID w eBPF i wciśnij ENTER, aby rozpocząć pętlę...")

    i = 0
    try:
        while True:
            i += 1
            print(f"[{i}] CREATE + WRITE...")
            with open(TEST_FILE, "w") as f:
                f.write(f"iteracja {i}\n")

            time.sleep(0.5)
            print(f"[{i}] CHMOD...")
            os.chmod(TEST_FILE, 0o644)

            time.sleep(0.5)
            print(f"[{i}] OPEN READ...")
            with open(TEST_FILE, "r") as f:
                _ = f.read()

            time.sleep(0.5)
            print(f"[{i}] UNLINK (usunięcie)...")
            os.unlink(TEST_FILE)

            time.sleep(1.0)
    except KeyboardInterrupt:
        if os.path.exists(TEST_FILE):
            os.unlink(TEST_FILE)
        print("\nZakończono.")

if __name__ == "__main__":
    main()