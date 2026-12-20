# SVAMI — quickstart

1. **Install the dependencies.** See `DEPENDENCIES_REQUIRED.txt` (what each
   one is for) and `requirements.txt` (exact pinned versions) in this
   directory. `run.sh` installs `cargo`/`rustc` and `unblob` for you
   automatically if they're missing; everything else listed there needs
   your system's package manager first (this project never uses sudo
   itself, so it can't install those for you).

2. **Create an `input` directory next to `svami/`, not inside it:**

   ```sh
   mkdir ../input
   ```

3. **Place the firmware image(s) you want analyzed in `input/`.**

4. **Run it:**

   ```sh
   cd svami
   ./run.sh
   ```

   This builds the pipeline (and the dashboard), then processes every file
   in `../input` and writes one report per firmware to `../output`.

   `./run.sh --pd <old-firmware> <new-firmware>` runs PatchDiff mode instead
   (differential analysis between two firmware versions) — see `./run.sh
   --help` for every other flag.
