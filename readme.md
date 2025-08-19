# Password Strength & Attack Simulation Lab

### DISCLAIMER: IT IS A MUST TO INSTALL THE FILE "rockyou.txt" FROM THIS LINK https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt AS IT IS REQUIRED FOR THE FIRST SIMULATION OR ELSE IT WONT WORK AND GIVE YOU INACCURATE READINGS.



## Purpose: Educate teams on password risk and policy design using safe, offline simulations—no live targets, don't worry about using real credentials as they wont be saved.

### What this project does

-Estimates password strength and crack-time without cracking (main.py).

-Simulates online attack constraints (rate-limits, lockouts, MFA prompts) against a mock auth service.

-Runs an offline dictionary coverage simulation (limited wordlist) against synthetic, salted hashes to illustrate why long unique passwords matter.

## ⚠️ Safety & Scope

-No live systems. No real user data.

-Uses synthetic users with Argon2id/bcrypt hashes and randomly generated passwords.

-Wordlists are used only as banned-password checks and coverage simulations.

-This is training/education content, not a penetration tool.

### Why this matters

-Length beats complexity: 3–4 random words or 14–16+ random chars typically yield ≥70–80 bits of entropy.

-Online attacks are throttled by policy → effectively impossible if controls exist.

-Offline attacks are where risk lives → strong hashing (Argon2id/bcrypt) + high entropy makes rigs uneconomical.

### Outcome: shows you how hackers even with limited resources can still hack a password they don't have on their list which is why it is adviced to change your password every year to prevent hackers from having access to your accounts.