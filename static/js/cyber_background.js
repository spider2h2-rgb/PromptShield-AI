/**
 * PromptShield AI — Cybernetic Animated Background Engine
 * Lightweight, GPU-accelerated canvas constellation & particle mesh
 */

(function () {
    "use strict";

    // Check user preference for reduced motion
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    function initCyberBackground() {
        // Ensure container exists
        let container = document.querySelector(".cyber-bg-container");
        if (!container) {
            container = document.createElement("div");
            container.className = "cyber-bg-container";
            container.setAttribute("aria-hidden", "true");

            container.innerHTML = `
                <div class="cyber-bg-grid"></div>
                <div class="cyber-orb cyber-orb-1"></div>
                <div class="cyber-orb cyber-orb-2"></div>
                <div class="cyber-orb cyber-orb-3"></div>
                <div class="cyber-orb cyber-orb-4"></div>
                <div class="cyber-scanline"></div>
                <canvas id="cyber-canvas"></canvas>
            `;
            document.body.prepend(container);
        }

        const canvas = document.getElementById("cyber-canvas");
        if (!canvas) return;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;

        let width = (canvas.width = window.innerWidth);
        let height = (canvas.height = window.innerHeight);

        let animationFrameId = null;
        let isVisible = true;

        // Particle configuration
        const PARTICLE_COUNT = Math.min(Math.floor((width * height) / 22000), 75);
        const MAX_CONNECT_DIST = 135;
        const MOUSE_RADIUS = 160;

        const mouse = {
            x: null,
            y: null,
            targetX: null,
            targetY: null,
            active: false
        };

        const colors = [
            { r: 6, g: 182, b: 212 },   // Cyan
            { r: 56, g: 189, b: 248 },  // Sky
            { r: 99, g: 102, b: 241 },  // Indigo
            { r: 139, g: 92, b: 246 },  // Violet
            { r: 16, g: 185, b: 129 }   // Emerald
        ];

        class Particle {
            constructor() {
                this.reset(true);
            }

            reset(initial = false) {
                this.x = Math.random() * width;
                this.y = initial ? Math.random() * height : (Math.random() > 0.5 ? -10 : height + 10);
                this.vx = (Math.random() - 0.5) * 0.75;
                this.vy = (Math.random() - 0.5) * 0.75;
                this.size = Math.random() * 2.2 + 1;
                this.color = colors[Math.floor(Math.random() * colors.length)];
                this.alpha = Math.random() * 0.5 + 0.35;
                this.baseAlpha = this.alpha;
                this.pulseSpeed = Math.random() * 0.03 + 0.01;
                this.pulseAngle = Math.random() * Math.PI * 2;
            }

            update() {
                // Movement
                this.x += this.vx;
                this.y += this.vy;

                // Gentle pulsing alpha
                this.pulseAngle += this.pulseSpeed;
                this.alpha = this.baseAlpha + Math.sin(this.pulseAngle) * 0.2;

                // Mouse interaction (repel gently)
                if (mouse.active && mouse.x !== null && mouse.y !== null) {
                    const dx = this.x - mouse.x;
                    const dy = this.y - mouse.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);

                    if (dist < MOUSE_RADIUS) {
                        const force = (1 - dist / MOUSE_RADIUS) * 2.5;
                        const angle = Math.atan2(dy, dx);
                        this.x += Math.cos(angle) * force;
                        this.y += Math.sin(angle) * force;
                        this.alpha = Math.min(1, this.alpha + 0.3);
                    }
                }

                // Wrap around edges
                if (this.x < -20) this.x = width + 20;
                else if (this.x > width + 20) this.x = -20;
                if (this.y < -20) this.y = height + 20;
                else if (this.y > height + 20) this.y = -20;
            }

            draw() {
                ctx.beginPath();
                ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);
                ctx.fillStyle = `rgba(${this.color.r}, ${this.color.g}, ${this.color.b}, ${Math.max(0.1, this.alpha)})`;
                ctx.shadowColor = `rgba(${this.color.r}, ${this.color.g}, ${this.color.b}, 0.8)`;
                ctx.shadowBlur = 8;
                ctx.fill();
                ctx.shadowBlur = 0; // reset
            }
        }

        // Initialize particles
        const particles = [];
        for (let i = 0; i < PARTICLE_COUNT; i++) {
            particles.push(new Particle());
        }

        function drawConnections() {
            for (let i = 0; i < particles.length; i++) {
                for (let j = i + 1; j < particles.length; j++) {
                    const p1 = particles[i];
                    const p2 = particles[j];
                    const dx = p1.x - p2.x;
                    const dy = p1.y - p2.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);

                    if (dist < MAX_CONNECT_DIST) {
                        const alpha = (1 - dist / MAX_CONNECT_DIST) * 0.22;
                        ctx.beginPath();
                        ctx.moveTo(p1.x, p1.y);
                        ctx.lineTo(p2.x, p2.y);
                        ctx.strokeStyle = `rgba(56, 189, 248, ${alpha})`;
                        ctx.lineWidth = 0.8;
                        ctx.stroke();
                    }
                }

                // Connect to mouse if close
                if (mouse.active && mouse.x !== null && mouse.y !== null) {
                    const p = particles[i];
                    const dx = p.x - mouse.x;
                    const dy = p.y - mouse.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);

                    if (dist < MOUSE_RADIUS) {
                        const alpha = (1 - dist / MOUSE_RADIUS) * 0.35;
                        ctx.beginPath();
                        ctx.moveTo(p.x, p.y);
                        ctx.lineTo(mouse.x, mouse.y);
                        ctx.strokeStyle = `rgba(6, 182, 212, ${alpha})`;
                        ctx.lineWidth = 1;
                        ctx.stroke();
                    }
                }
            }
        }

        function animate() {
            if (!isVisible) return;

            ctx.clearRect(0, 0, width, height);

            // Smooth mouse interpolation
            if (mouse.targetX !== null && mouse.targetY !== null) {
                if (mouse.x === null) {
                    mouse.x = mouse.targetX;
                    mouse.y = mouse.targetY;
                } else {
                    mouse.x += (mouse.targetX - mouse.x) * 0.15;
                    mouse.y += (mouse.targetY - mouse.y) * 0.15;
                }
            }

            drawConnections();

            for (let i = 0; i < particles.length; i++) {
                particles[i].update();
                particles[i].draw();
            }

            if (!prefersReducedMotion) {
                animationFrameId = requestAnimationFrame(animate);
            }
        }

        // Window resize handler
        let resizeTimeout;
        window.addEventListener("resize", function () {
            clearTimeout(resizeTimeout);
            resizeTimeout = setTimeout(function () {
                width = canvas.width = window.innerWidth;
                height = canvas.height = window.innerHeight;
            }, 100);
        });

        // Mouse listeners
        window.addEventListener("mousemove", function (e) {
            mouse.targetX = e.clientX;
            mouse.targetY = e.clientY;
            mouse.active = true;
        });

        window.addEventListener("mouseleave", function () {
            mouse.active = false;
            mouse.targetX = null;
            mouse.targetY = null;
            mouse.x = null;
            mouse.y = null;
        });

        // Tab visibility handler to pause loop when user changes tabs
        document.addEventListener("visibilitychange", function () {
            if (document.hidden) {
                isVisible = false;
                if (animationFrameId) cancelAnimationFrame(animationFrameId);
            } else {
                isVisible = true;
                if (!prefersReducedMotion) {
                    animationFrameId = requestAnimationFrame(animate);
                }
            }
        });

        // Start animation
        if (!prefersReducedMotion) {
            animate();
        } else {
            // Draw single static frame
            drawConnections();
            particles.forEach((p) => p.draw());
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initCyberBackground);
    } else {
        initCyberBackground();
    }
})();
