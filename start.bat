@echo off
start cmd /k "cd backend && venv\Scripts\activate && python app.py"
start cmd /k "cd frontend && npm run dev"
echo Both servers starting...
echo Frontend: http://localhost:5173
echo Backend:  http://localhost:5000/api/stats
pause