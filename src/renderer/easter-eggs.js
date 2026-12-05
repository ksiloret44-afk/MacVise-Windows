'use strict';

(function initEasterEggs() {
  const KONAMI = ['ArrowUp', 'ArrowUp', 'ArrowDown', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'ArrowLeft', 'ArrowRight', 'b', 'a'];
  let pos = 0;

  window.addEventListener('keydown', (e) => {
    const k = e.key.length === 1 ? e.key.toLowerCase() : e.key;
    if (k === KONAMI[pos]) {
      pos++;
      if (pos === KONAMI.length) {
        pos = 0;
        window.launchMatrixRain();
      }
    } else {
      pos = k === KONAMI[0] ? 1 : 0;
    }
  });

  window.launchMatrixRain = function () {
    if (document.getElementById('matrixOverlay')) return;
    const overlay = document.createElement('div');
    overlay.id = 'matrixOverlay';
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;background:#000;cursor:pointer;';
    const canvas = document.createElement('canvas');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    overlay.appendChild(canvas);
    const hint = document.createElement('div');
    hint.textContent = 'WAKE UP, NEO… (Cliquez ou Échap pour fermer)';
    hint.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);color:#22c55e;font-family:Consolas,monospace;font-size:13px;background:rgba(0,0,0,0.75);padding:8px 16px;border:1px solid #22c55e;border-radius:8px;';
    overlay.appendChild(hint);
    document.body.appendChild(overlay);

    const ctx = canvas.getContext('2d');
    const cols = Math.floor(canvas.width / 16);
    const drops = Array(cols).fill(1);
    const chars = '01アイウエオカキクケコMACVISESSHSFTP';

    const timer = setInterval(() => {
      ctx.fillStyle = 'rgba(0, 0, 0, 0.06)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = '#24e652';
      ctx.font = '15px Consolas, monospace';
      for (let i = 0; i < drops.length; i++) {
        const ch = chars[Math.floor(Math.random() * chars.length)];
        ctx.fillText(ch, i * 16, drops[i] * 16);
        if (drops[i] * 16 > canvas.height && Math.random() > 0.975) drops[i] = 0;
        drops[i]++;
      }
    }, 40);

    const close = () => { clearInterval(timer); overlay.remove(); window.removeEventListener('keydown', esc); };
    const esc = (e) => { if (e.key === 'Escape') close(); };
    overlay.addEventListener('click', close);
    window.addEventListener('keydown', esc);
  };

  window.launchSnakeSSH = function () {
    if (document.getElementById('snakeOverlay')) return;
    const overlay = document.createElement('div');
    overlay.id = 'snakeOverlay';
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,0.82);display:flex;align-items:center;justify-content:center;';
    overlay.innerHTML = `
      <div style="background:#0c1118;border:1px solid #24e652;border-radius:14px;padding:18px;text-align:center;color:#e6edf5;font-family:Consolas,monospace;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
          <strong>🐍 Snake SSH</strong>
          <span id="snakeScore">Score: 0</span>
          <button id="snakeClose" style="background:none;border:none;color:#f87171;cursor:pointer;font-size:15px">✕</button>
        </div>
        <canvas id="snakeCanvas" width="360" height="360" style="background:#04080d;border:1px solid #1f3326;border-radius:8px"></canvas>
        <div style="font-size:11px;color:#8a97a8;margin-top:8px">Flèches directionnelles pour jouer · Échap pour quitter</div>
      </div>`;
    document.body.appendChild(overlay);

    const ctx = document.getElementById('snakeCanvas').getContext('2d');
    const grid = 18;
    let snake = [{ x: 10, y: 10 }];
    let dir = { x: 1, y: 0 };
    let food = { x: 15, y: 10 };
    let score = 0;

    const onKey = (e) => {
      if (e.key === 'Escape') return close();
      if (e.key === 'ArrowUp' && dir.y === 0) dir = { x: 0, y: -1 };
      if (e.key === 'ArrowDown' && dir.y === 0) dir = { x: 0, y: 1 };
      if (e.key === 'ArrowLeft' && dir.x === 0) dir = { x: -1, y: 0 };
      if (e.key === 'ArrowRight' && dir.x === 0) dir = { x: 1, y: 0 };
    };
    window.addEventListener('keydown', onKey);

    const loop = setInterval(() => {
      const head = { x: (snake[0].x + dir.x + 20) % 20, y: (snake[0].y + dir.y + 20) % 20 };
      if (snake.some(s => s.x === head.x && s.y === head.y)) {
        snake = [{ x: 10, y: 10 }]; score = 0;
      } else {
        snake.unshift(head);
        if (head.x === food.x && head.y === food.y) {
          score += 10;
          food = { x: Math.floor(Math.random() * 20), y: Math.floor(Math.random() * 20) };
        } else {
          snake.pop();
        }
      }
      document.getElementById('snakeScore').textContent = `Score: ${score}`;
      ctx.fillStyle = '#04080d'; ctx.fillRect(0, 0, 360, 360);
      ctx.fillStyle = '#ff38d1'; ctx.fillRect(food.x * grid + 2, food.y * grid + 2, grid - 4, grid - 4);
      ctx.fillStyle = '#24e652';
      snake.forEach(s => ctx.fillRect(s.x * grid + 1, s.y * grid + 1, grid - 2, grid - 2));
    }, 110);

    const close = () => { clearInterval(loop); window.removeEventListener('keydown', onKey); overlay.remove(); };
    document.getElementById('snakeClose').addEventListener('click', close);
  };
})();
