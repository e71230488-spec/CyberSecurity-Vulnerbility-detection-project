/**
 * SecureScan AI - Frontend Interactivity & Operations Console Controller
 * ======================================================================
 * Manages:
 * 1. Chart.js dynamic severity doughnut visualization from JSON telemetry.
 * 2. Responsive sidebar toggle state for mobile & desktop layouts.
 * 3. Graceful auto-dismissal of temporary flash alerts after 5 seconds.
 */

document.addEventListener("DOMContentLoaded", function () {
    // -------------------------------------------------------------------------
    // 1. Chart.js Severity Doughnut Chart
    // -------------------------------------------------------------------------
    const chartCanvas = document.getElementById("severityDoughnutChart");

    if (chartCanvas && typeof Chart !== "undefined") {
        try {
            const rawData = chartCanvas.getAttribute("data-severity");
            const severityStats = rawData ? JSON.parse(rawData) : {};

            const critical = Number(severityStats.Critical) || 0;
            const high = Number(severityStats.High) || 0;
            const medium = Number(severityStats.Medium) || 0;
            const low = Number(severityStats.Low) || 0;
            const info = Number(severityStats.Info) || 0;

            const totalFindings = critical + high + medium + low + info;

            if (totalFindings > 0) {
                new Chart(chartCanvas, {
                    type: "doughnut",
                    data: {
                        labels: ["Critical", "High", "Medium", "Low", "Informational"],
                        datasets: [
                            {
                                data: [critical, high, medium, low, info],
                                backgroundColor: [
                                    "#ef4444", // Critical Red
                                    "#f97316", // High Orange
                                    "#eab308", // Medium Yellow
                                    "#10b981", // Low Green
                                    "#38bdf8", // Informational Blue
                                ],
                                borderColor: "#162032",
                                borderWidth: 3,
                                hoverOffset: 6,
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: {
                                position: "bottom",
                                labels: {
                                    color: "#94a3b8",
                                    font: {
                                        size: 11,
                                        family: "'Segoe UI', system-ui, sans-serif",
                                    },
                                    padding: 14,
                                    usePointStyle: true,
                                    pointStyle: "circle",
                                },
                            },
                            tooltip: {
                                backgroundColor: "#0f172a",
                                titleColor: "#f8fafc",
                                bodyColor: "#94a3b8",
                                borderColor: "#334155",
                                borderWidth: 1,
                                padding: 10,
                                boxPadding: 6,
                                usePointStyle: true,
                                callbacks: {
                                    label: function (context) {
                                        const count = context.raw || 0;
                                        const pct = ((count / totalFindings) * 100).toFixed(1);
                                        return ` ${context.label}: ${count} (${pct}%)`;
                                    },
                                },
                            },
                        },
                        cutout: "70%",
                    },
                });
            }
        } catch (err) {
            console.error("SecureScan AI: Failed to initialize severity doughnut chart", err);
        }
    }

    // -------------------------------------------------------------------------
    // 1b. Chart.js Historical Risk Trend Line Chart
    // -------------------------------------------------------------------------
    const trendCanvas = document.getElementById("trendLineChart");
    if (trendCanvas && typeof Chart !== "undefined") {
        try {
            const rawLabels = trendCanvas.getAttribute("data-labels");
            const rawScores = trendCanvas.getAttribute("data-scores");
            const labels = rawLabels ? JSON.parse(rawLabels) : [];
            const scores = rawScores ? JSON.parse(rawScores) : [];

            if (labels.length > 0) {
                new Chart(trendCanvas, {
                    type: "line",
                    data: {
                        labels: labels,
                        datasets: [
                            {
                                label: "Scan Risk Score (CVSS)",
                                data: scores,
                                borderColor: "#06b6d4",
                                backgroundColor: "rgba(6, 182, 212, 0.15)",
                                fill: true,
                                tension: 0.35,
                                pointBackgroundColor: "#38bdf8",
                                pointBorderColor: "#0f172a",
                                pointRadius: 4,
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            y: {
                                min: 0,
                                max: 10,
                                grid: { color: "rgba(51, 65, 85, 0.4)" },
                                ticks: { color: "#94a3b8" },
                            },
                            x: {
                                grid: { color: "rgba(51, 65, 85, 0.2)" },
                                ticks: { color: "#94a3b8" },
                            },
                        },
                        plugins: {
                            legend: { display: false },
                        },
                    },
                });
            }
        } catch (err) {
            console.error("SecureScan AI: Failed to initialize trend line chart", err);
        }
    }

    // -------------------------------------------------------------------------
    // 2. Responsive Sidebar Toggle
    // -------------------------------------------------------------------------
    const sidebarToggleBtn = document.getElementById("sidebarToggle");
    const sidebarNav = document.getElementById("sidebarNav");

    if (sidebarToggleBtn && sidebarNav) {
        sidebarToggleBtn.addEventListener("click", function (e) {
            e.preventDefault();
            // Toggle sidebar visibility on mobile or collapse on desktop
            if (window.innerWidth < 992) {
                sidebarNav.classList.toggle("show");
            } else {
                sidebarNav.classList.toggle("collapsed");
                document.body.classList.toggle("sidebar-collapsed");
            }
        });

        // Close mobile drawer when clicking outside
        document.addEventListener("click", function (event) {
            if (
                window.innerWidth < 992 &&
                sidebarNav.classList.contains("show") &&
                !sidebarNav.contains(event.target) &&
                !sidebarToggleBtn.contains(event.target)
            ) {
                sidebarNav.classList.remove("show");
            }
        });
    }

    // -------------------------------------------------------------------------
    // 3. Auto-Dismiss Flash Alerts (5-Second Timeout)
    // -------------------------------------------------------------------------
    const flashAlerts = document.querySelectorAll(".alert.alert-dismissible");
    flashAlerts.forEach(function (alertElem) {
        setTimeout(function () {
            if (typeof bootstrap !== "undefined" && bootstrap.Alert) {
                const bsAlert = bootstrap.Alert.getOrCreateInstance(alertElem);
                if (bsAlert) {
                    bsAlert.close();
                }
            } else {
                // Fallback fade out if Bootstrap JS bundle is loading
                alertElem.style.transition = "opacity 0.5s ease";
                alertElem.style.opacity = "0";
                setTimeout(function () {
                    alertElem.remove();
                }, 500);
            }
        }, 5000);
    });

    // -------------------------------------------------------------------------
    // 4. Smooth KPI Number Counter Animation
    // -------------------------------------------------------------------------
    const kpiElements = document.querySelectorAll(".kpi-value, .display-6");
    kpiElements.forEach(function (el) {
        const textVal = el.innerText.trim();
        const targetNumber = parseFloat(textVal);
        if (!isNaN(targetNumber) && targetNumber > 0) {
            const isDecimal = textVal.includes(".");
            const duration = 800; // ms
            const startTime = performance.now();

            function step(currentTime) {
                const elapsed = currentTime - startTime;
                const progress = Math.min(elapsed / duration, 1);
                // Ease out cubic
                const easeOut = 1 - Math.pow(1 - progress, 3);
                const current = targetNumber * easeOut;

                el.innerText = isDecimal ? current.toFixed(1) : Math.floor(current);

                if (progress < 1) {
                    requestAnimationFrame(step);
                } else {
                    el.innerText = textVal;
                }
            }
            requestAnimationFrame(step);
        }
    });
});
