# import os

# def main():
#     base_name = "file"

#     try:
#         os.system(f"mkdir build")
#         os.system(f"cd build && cmake .. ")
#         os.system(f"cd build && cmake --build .")

#     except Exception as e:
#         print(e)
#         exit(1)



# if __name__ == "__main__":
#     main()


from pathlib import Path
import subprocess

def run(command: list[str], cwd: Path) -> None:
    subprocess.run(command, cwd=cwd, check=True)

def main() -> None:
    project_dir = Path(__file__).resolve().parent
    build_dir = project_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)

    run(["cmake", "-S", str(project_dir), "-B", str(build_dir)], project_dir)
    run(["cmake", "--build", str(build_dir)], project_dir)

if __name__ == "__main__":
    main()
