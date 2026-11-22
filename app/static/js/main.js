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
    // 0a. Mockup-Accurate Vulnerability Donut Chart
    // -------------------------------------------------------------------------
    const mockupDonutCanvas = document.getElementById("mockupDonutChart");
    if (mockupDonutCanvas && typeof Chart !== "undefined") {
        try {
            const rawData = mockupDonutCanvas.getAttribute("data-severity");
            const severityStats = rawData ? JSON.parse(rawData) : {};

            const critical = Number(severityStats.Critical) || 0;
            const high = Number(severityStats.High) || 0;
            const medium = Number(severityStats.Medium) || 0;
            const low = Number(severityStats.Low) || 0;

            const total = critical + high + medium + low;
            const chartData = total > 0 ? [critical, high, medium, low] : [1, 1, 1, 1];
            const bgColors = total > 0 
                ? ["#ef4444", "#f97316", "#eab308", "#10b981"]
                : ["#334155", "#1e293b", "#0f172a", "#1e293b"];

            new Chart(mockupDonutCanvas, {
                type: "doughnut",
                data: {
                    labels: ["Critical", "High", "Medium", "Low"],
                    datasets: [
                        {
                            data: chartData,
                            backgroundColor: bgColors,
                            borderColor: "#0d1424",
                            borderWidth: 3,
                            hoverOffset: 6,
                        },
                    ],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false },
                        tooltip: {
                            enabled: total > 0,
                            backgroundColor: "#080d1a",
                            titleColor: "#f8fafc",
                            bodyColor: "#94a3b8",
                            borderColor: "rgba(255, 255, 255, 0.1)",
                            borderWidth: 1,
                            padding: 10,
                            callbacks: {
                                label: function (context) {
                                    const val = context.raw || 0;
                                    const pct = total > 0 ? ((val / total) * 100).toFixed(0) : 0;
                                    return ` ${context.label}: ${val} (${pct}%)`;
                                },
                            },
                        },
                    },
                    cutout: "75%",
                },
            });
        } catch (err) {
            console.error("SecureScan AI: Failed to initialize mockup donut chart", err);
        }
    }

    // -------------------------------------------------------------------------
    // 0b. Mockup-Accurate Scan Statistics Multi-Line Area Chart
    // -------------------------------------------------------------------------
    const scanStatsCanvas = document.getElementById("scanStatisticsAreaChart");
    if (scanStatsCanvas && typeof Chart !== "undefined") {
        try {
            const rawJson = scanStatsCanvas.getAttribute("data-stats");
            const statsData = rawJson ? JSON.parse(rawJson) : {};
            const initialData = statsData.this_month || {
                labels: ["Week 1", "Week 2", "Week 3", "Week 4"],
                website: [4, 6, 8, 7],
                code: [1, 4, 6, 5],
            };

            const ctx = scanStatsCanvas.getContext("2d");

            // Gradient fills
            const blueGrad = ctx.createLinearGradient(0, 0, 0, 180);
            blueGrad.addColorStop(0, "rgba(14, 165, 233, 0.35)");
            blueGrad.addColorStop(1, "rgba(14, 165, 233, 0.0)");

            const greenGrad = ctx.createLinearGradient(0, 0, 0, 180);
            greenGrad.addColorStop(0, "rgba(16, 185, 129, 0.3)");
            greenGrad.addColorStop(1, "rgba(16, 185, 129, 0.0)");

            const areaChart = new Chart(scanStatsCanvas, {
                type: "line",
                data: {
                    labels: initialData.labels,
                    datasets: [
                        {
                            label: "Website Scans",
                            data: initialData.website,
                            borderColor: "#0ea5e9",
                            backgroundColor: blueGrad,
                            fill: true,
                            tension: 0.4,
                            pointBackgroundColor: "#ffffff",
                            pointBorderColor: "#0ea5e9",
                            pointBorderWidth: 2,
                            pointRadius: 4,
                            pointHoverRadius: 6,
                        },
                        {
                            label: "Code Analysis",
                            data: initialData.code,
                            borderColor: "#10b981",
                            backgroundColor: greenGrad,
                            fill: true,
                            tension: 0.4,
                            pointBackgroundColor: "#ffffff",
                            pointBorderColor: "#10b981",
                            pointBorderWidth: 2,
                            pointRadius: 4,
                            pointHoverRadius: 6,
                        },
                    ],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: {
                        mode: "index",
                        intersect: false,
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            grid: {
                                color: "rgba(255, 255, 255, 0.05)",
                            },
                            ticks: {
                                color: "#64748b",
                                font: { size: 10 },
                                stepSize: 2,
                            },
                        },
                        x: {
                            grid: {
                                display: false,
                            },
                            ticks: {
                                color: "#64748b",
                                font: { size: 11 },
                            },
                        },
                    },
                    plugins: {
                        legend: { display: false },
                        tooltip: {
                            backgroundColor: "#080d1a",
                            titleColor: "#f8fafc",
                            bodyColor: "#cbd5e1",
                            borderColor: "rgba(255, 255, 255, 0.1)",
                            borderWidth: 1,
                            padding: 10,
                        },
                    },
                },
            });

            // Timeframe toggle event listener
            const toggleContainer = document.getElementById("statsTimeframeToggles");
            if (toggleContainer) {
                const buttons = toggleContainer.querySelectorAll(".timeframe-pill-btn");
                buttons.forEach(btn => {
                    btn.addEventListener("click", function () {
                        buttons.forEach(b => b.classList.remove("active"));
                        this.classList.add("active");
                        const period = this.getAttribute("data-period");
                        if (statsData[period]) {
                            areaChart.data.labels = statsData[period].labels;
                            areaChart.data.datasets[0].data = statsData[period].website;
                            areaChart.data.datasets[1].data = statsData[period].code;
                            areaChart.update();
                        }
                    });
                });
            }
        } catch (err) {
            console.error("SecureScan AI: Failed to initialize scan statistics area chart", err);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Chart.js Severity Doughnut Chart (Legacy Support)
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
