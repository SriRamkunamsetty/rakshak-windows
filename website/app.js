// RAKSHAK Website — Scroll reveals, counters, 3D tilt, screenshot theater & download guide
(() => {
  const scrollBar = document.getElementById("scrollBar");
  const spotlight = document.getElementById("spotlight");

  // Smooth scroll progress bar
  window.addEventListener("scroll", () => {
    const h = document.documentElement.scrollHeight - window.innerHeight;
    const pct = h > 0 ? (window.scrollY / h) * 100 : 0;
    scrollBar.style.width = `${Math.min(100, Math.max(0, pct))}%`;
  }, { passive: true });

  // Subtle cursor spotlight
  window.addEventListener("pointermove", (e) => {
    spotlight.style.setProperty("--mx", `${e.clientX}px`);
    spotlight.style.setProperty("--my", `${e.clientY}px`);
  }, { passive: true });

  // Scroll-triggered reveals + animated counters
  const countAnimated = new WeakSet();
  const animateCount = (el) => {
    if (countAnimated.has(el)) return;
    countAnimated.add(el);
    const target = Number(el.dataset.count || 0);
    const suffix = el.dataset.suffix || "";
    const duration = 1100;
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = `${Math.round(target * eased)}${suffix}`;
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };

  const io = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.add("in");
        entry.target.querySelectorAll("[data-count]").forEach(animateCount);
        io.unobserve(entry.target);
      }
    });
  }, { threshold: 0.14 });

  document.querySelectorAll(".reveal").forEach((node) => io.observe(node));

  // 3D perspective tilt cards
  document.querySelectorAll(".tilt").forEach((card) => {
    card.addEventListener("pointermove", (e) => {
      const r = card.getBoundingClientRect();
      const px = (e.clientX - r.left) / r.width - 0.5;
      const py = (e.clientY - r.top) / r.height - 0.5;
      card.style.setProperty("--rx", `${(-py * 7).toFixed(2)}deg`);
      card.style.setProperty("--ry", `${(px * 7).toFixed(2)}deg`);
    });
    card.addEventListener("pointerleave", () => {
      card.style.setProperty("--rx", "0deg");
      card.style.setProperty("--ry", "0deg");
    });
  });

  // Interactive screenshot showcase with smooth cross-fade + zoom
  const shotImg = document.getElementById("shotImg");
  const shotTitle = document.getElementById("shotTitle");
  const shotDesc = document.getElementById("shotDesc");
  document.querySelectorAll("#shotTabs .tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.classList.contains("active")) return;
      document.querySelectorAll("#shotTabs .tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      shotImg.classList.add("switching");
      setTimeout(() => {
        shotImg.src = btn.dataset.img;
        shotImg.alt = btn.dataset.title;
        shotTitle.textContent = btn.dataset.title;
        shotDesc.textContent = btn.dataset.desc;
        shotImg.onload = () => shotImg.classList.remove("switching");
        setTimeout(() => shotImg.classList.remove("switching"), 120);
      }, 170);
    });
  });

  // Download guide modal
  const modal = document.getElementById("dlModal");
  document.querySelectorAll(".js-download").forEach((link) => {
    link.addEventListener("click", () => {
      setTimeout(() => modal.classList.add("open"), 260);
    });
  });
  document.getElementById("closeModal").addEventListener("click", () => modal.classList.remove("open"));
  modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.remove("open"); });

  // Copy SHA-256 button
  const copyBtn = document.getElementById("copySha");
  const shaEl = document.getElementById("shaValue");
  copyBtn.addEventListener("click", async () => {
    const raw = (shaEl.dataset.sha || shaEl.textContent.replace("SHA-256:", "")).trim();
    try {
      await navigator.clipboard.writeText(raw);
      copyBtn.textContent = "Copied!";
      setTimeout(() => { copyBtn.textContent = "Copy SHA-256"; }, 1800);
    } catch {
      copyBtn.textContent = "Select & Copy";
    }
  });

  // One-click copy buttons for PowerShell command blocks
  document.querySelectorAll(".js-copy").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = "Copy"; }, 1800);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        btn.textContent = "Selected";
        setTimeout(() => { btn.textContent = "Copy"; }, 1800);
      }
    });
  });

  // Live cycling protection message under the radar shield
  const radarStatus = document.getElementById("radarStatus");
  if (radarStatus) {
    const msgs = [
      "Watching Windows processes, files & network live",
      "Checking Downloads & USB drives for hidden malware",
      "Explaining every alert in plain words & next steps",
      "Stopping bad IPs & files only with your approval",
      "100% offline & private — your data stays on your PC",
    ];
    let idx = 0;
    setInterval(() => {
      radarStatus.classList.add("fade");
      setTimeout(() => {
        idx = (idx + 1) % msgs.length;
        radarStatus.textContent = msgs[idx];
        radarStatus.classList.remove("fade");
      }, 280);
    }, 3400);
  }
})();
