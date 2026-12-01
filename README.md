# Spustenie

Vyžaduje Python 3.10 alebo novší.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Otvorte [http://localhost:5000](http://localhost:5000).

Pri každom spustení aplikácia vytvorí novú lokálnu databázu `lab.sqlite3`.

Vo Windows PowerShelli použite:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```
