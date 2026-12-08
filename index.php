
<?php
$pageTitle = "AdPurity | Stop Paying for Fake Clicks";
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="AdPurity protects your advertising budget from invalid clicks, suspicious traffic and click fraud.">
    <title><?= htmlspecialchars($pageTitle) ?></title>

    <script src="https://cdn.tailwindcss.com"></script>

    <script>
        tailwind.config = {
            theme: {
                extend: {
                    colors: {
                        brand: '#635BFF',
                        ink: '#151827',
                        muted: '#667085',
                        surface: '#F8F9FC'
                    }
                }
            }
        }
    </script>

    <style>
        html { scroll-behavior: smooth; }
        body { font-family: Inter, ui-sans-serif, system-ui, sans-serif; }
        .gradient-text {
            background: linear-gradient(90deg, #635BFF, #9B70F5);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
    </style>
</head>

<body class="bg-white text-ink">

<!-- Navigation -->
<header class="sticky top-0 z-50 bg-white/95 backdrop-blur border-b border-gray-100">
    <nav class="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">

        <a href="index.php" class="text-2xl font-extrabold tracking-tight">
            Ad<span class="text-brand">Purity</span>
        </a>

        <div class="hidden lg:flex items-center gap-8 text-sm font-medium text-gray-600">
            <a href="#how-it-works" class="hover:text-brand">How it works</a>
            <a href="blog.php" class="hover:text-brand">Blog</a>
            <a href="tools.php" class="hover:text-brand">Free tools</a>
            <a href="resources.php" class="hover:text-brand">Resources</a>
        </div>

        <div class="hidden lg:flex items-center gap-5">
            <a href="auth/login.php" class="text-sm font-semibold hover:text-brand">Login</a>
            <a href="auth/register.php"
               class="bg-brand text-white px-5 py-3 rounded-lg text-sm font-semibold hover:bg-indigo-700 transition">
                Protect budget
            </a>
        </div>

        <button id="menuBtn" class="lg:hidden text-2xl" aria-label="Toggle navigation">
            ☰
        </button>
    </nav>

    <div id="mobileMenu" class="hidden lg:hidden px-6 pb-5 space-y-4 text-sm">
        <a href="#how-it-works" class="block">How it works</a>
        <a href="blog.php" class="block">Blog</a>
        <a href="tools.php" class="block">Free tools</a>
        <a href="resources.php" class="block">Resources</a>
        <a href="auth/login.php" class="block">Login</a>
        <a href="auth/register.php" class="block text-brand font-bold">Protect budget</a>
    </div>
</header>

<!-- Hero -->
<section class="bg-surface">
    <div class="max-w-7xl mx-auto px-6 py-20 lg:py-28 grid lg:grid-cols-2 gap-16 items-center">

        <div>
            <div class="inline-flex items-center gap-2 bg-indigo-50 text-brand px-4 py-2 rounded-full text-xs font-bold mb-7">
                <span class="w-2 h-2 rounded-full bg-green-500"></span>
                Privacy-conscious click fraud protection
            </div>

            <h1 class="text-5xl md:text-6xl lg:text-7xl font-extrabold tracking-tight leading-tight">
                Stop paying for clicks that
                <span class="gradient-text">were never going to buy.</span>
            </h1>

            <p class="mt-7 text-lg text-muted leading-relaxed max-w-xl">
                AdPurity watches every paid click, flags suspicious behavior,
                and helps you block repeat offenders before they poison your
                data, leads, and budget.
            </p>

            <div class="mt-9 flex flex-wrap gap-4">
                <a href="pricing.php"
                   class="bg-brand text-white px-7 py-4 rounded-xl font-bold hover:bg-indigo-700 transition">
                    View pricing
                </a>

                <a href="calculator.php"
                   class="bg-white border border-gray-200 px-7 py-4 rounded-xl font-bold hover:border-brand transition">
                    Estimate wasted spend
                </a>
            </div>

            <p class="mt-6 text-sm text-gray-500">
                No complex setup. One lightweight script.
            </p>
        </div>

        <!-- Dashboard Preview -->
        <div class="bg-white rounded-3xl border border-gray-200 shadow-xl p-6 md:p-8">

            <div class="flex justify-between items-center mb-8">
                <div>
                    <p class="text-sm text-gray-500">Live traffic quality</p>
                    <h3 class="text-xl font-bold mt-1">Protecting</h3>
                </div>

                <span class="bg-green-50 text-green-700 text-xs px-3 py-2 rounded-full font-bold">
                    Live detection
                </span>
            </div>

            <div class="grid grid-cols-2 gap-4 mb-8">

                <div class="bg-surface rounded-xl p-5">
                    <p class="text-xs text-gray-500">Risk score</p>
                    <p class="text-3xl font-extrabold text-red-500 mt-2">87</p>
                    <p class="text-xs text-red-500 mt-1">Suspicious</p>
                </div>

                <div class="bg-surface rounded-xl p-5">
                    <p class="text-xs text-gray-500">Blocked today</p>
                    <p class="text-3xl font-extrabold mt-2">142</p>
                    <p class="text-xs text-gray-500 mt-1">Invalid clicks</p>
                </div>

            </div>

            <h4 class="font-bold mb-4">Recent signals</h4>

            <div class="space-y-4">

                <div class="flex justify-between items-center border-b pb-4">
                    <div>
                        <p class="text-sm font-semibold">Repeat IP</p>
                        <p class="text-xs text-gray-500">14 clicks / 2h</p>
                    </div>
                    <span class="text-xs bg-red-50 text-red-600 px-3 py-2 rounded-lg">High risk</span>
                </div>

                <div class="flex justify-between items-center border-b pb-4">
                    <div>
                        <p class="text-sm font-semibold">Bot user-agent pattern</p>
                        <p class="text-xs text-gray-500">Automated traffic detected</p>
                    </div>
                    <span class="text-xs bg-red-50 text-red-600 px-3 py-2 rounded-lg">Blocked</span>
                </div>

                <div class="flex justify-between items-center border-b pb-4">
                    <div>
                        <p class="text-sm font-semibold">Zero engagement session</p>
                        <p class="text-xs text-gray-500">Unusual visitor behavior</p>
                    </div>
                    <span class="text-xs bg-yellow-50 text-yellow-700 px-3 py-2 rounded-lg">Flagged</span>
                </div>

                <div class="flex justify-between items-center">
                    <div>
                        <p class="text-sm font-semibold">Clean conversion path</p>
                        <p class="text-xs text-gray-500">Normal visitor behavior</p>
                    </div>
                    <span class="text-xs bg-green-50 text-green-700 px-3 py-2 rounded-lg">Allowed</span>
                </div>

            </div>

            <div class="mt-8 pt-6 border-t grid grid-cols-3 gap-3 text-center">
                <div>
                    <p class="text-2xl font-extrabold">1,284</p>
                    <p class="text-xs text-gray-500">Clicks checked</p>
                </div>
                <div>
                    <p class="text-2xl font-extrabold">11%</p>
                    <p class="text-xs text-gray-500">Invalid rate</p>
                </div>
                <div>
                    <p class="text-2xl font-extrabold">142</p>
                    <p class="text-xs text-gray-500">Blocked</p>
                </div>
            </div>

        </div>
    </div>
</section>

<!-- Platforms -->
<section class="border-b border-gray-100 py-8">
    <div class="max-w-7xl mx-auto px-6 text-center">
        <p class="text-xs uppercase tracking-widest text-gray-400 font-bold mb-5">
            Built for the advertising platforms you use
        </p>

        <div class="flex flex-wrap justify-center gap-12 text-lg font-bold text-gray-500">
            <span>Google Ads</span>
            <span>Meta Ads</span>
            <span>Microsoft Ads</span>
        </div>
    </div>
</section>

<!-- Benefits -->
<section class="py-24">
    <div class="max-w-7xl mx-auto px-6">

        <div class="max-w-2xl mb-14">
            <p class="text-brand font-bold text-sm uppercase tracking-widest">Why AdPurity</p>
            <h2 class="text-4xl font-extrabold mt-4">Your advertising budget deserves better.</h2>
            <p class="text-gray-500 mt-4 leading-relaxed">
                Every invalid click makes your advertising data less reliable.
                Identify suspicious traffic before it damages your campaigns.
            </p>
        </div>

        <div class="grid md:grid-cols-3 gap-10">

            <div>
                <div class="w-12 h-12 rounded-xl bg-indigo-50 text-brand flex items-center justify-center text-xl font-bold">01</div>
                <h3 class="font-bold text-xl mt-6">Spot fake clicks early</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Flag repeat IPs, bot user agents, fast clicks and
                    suspicious engagement patterns before they skew ROAS.
                </p>
            </div>

            <div>
                <div class="w-12 h-12 rounded-xl bg-indigo-50 text-brand flex items-center justify-center text-xl font-bold">02</div>
                <h3 class="font-bold text-xl mt-6">Reduce wasted spend</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Turn risky traffic into practical exclusions for
                    Google, Meta and Microsoft advertising campaigns.
                </p>
            </div>

            <div>
                <div class="w-12 h-12 rounded-xl bg-indigo-50 text-brand flex items-center justify-center text-xl font-bold">03</div>
                <h3 class="font-bold text-xl mt-6">Trust your numbers again</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Keep reports cleaner so budget decisions are based
                    on real buyers, not noisy traffic.
                </p>
            </div>

        </div>
    </div>
</section>

<!-- Statistics -->
<section class="bg-surface py-16">
    <div class="max-w-7xl mx-auto px-6 grid grid-cols-2 md:grid-cols-4 gap-8 text-center">

        <div>
            <p class="text-4xl font-extrabold text-brand">3</p>
            <p class="text-gray-500 mt-2 text-sm">Ad platforms covered</p>
        </div>

        <div>
            <p class="text-4xl font-extrabold text-brand">1</p>
            <p class="text-gray-500 mt-2 text-sm">Lightweight tracking script</p>
        </div>

        <div>
            <p class="text-4xl font-extrabold text-brand">5</p>
            <p class="text-gray-500 mt-2 text-sm">Fraud checks</p>
        </div>

        <div>
            <p class="text-4xl font-extrabold text-brand">24/7</p>
            <p class="text-gray-500 mt-2 text-sm">Traffic monitoring</p>
        </div>

    </div>
</section>

<!-- How it works -->
<section id="how-it-works" class="py-24">
    <div class="max-w-7xl mx-auto px-6">

        <div class="text-center max-w-2xl mx-auto mb-16">
            <p class="text-brand font-bold text-sm uppercase tracking-widest">How it works</p>
            <h2 class="text-4xl font-extrabold mt-4">Three quiet steps.</h2>
            <p class="text-gray-500 mt-4">Protect your advertising without adding another complicated workflow.</p>
        </div>

        <div class="grid md:grid-cols-3 gap-10">

            <div class="border border-gray-200 rounded-2xl p-8">
                <p class="text-4xl font-extrabold text-indigo-200">01</p>
                <h3 class="text-xl font-bold mt-6">Detect</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Flag suspicious click patterns, repeated visits and
                    low-quality sessions as they arrive.
                </p>
            </div>

            <div class="border border-gray-200 rounded-2xl p-8">
                <p class="text-4xl font-extrabold text-indigo-200">02</p>
                <h3 class="text-xl font-bold mt-6">Block</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Turn risky traffic into practical exclusions
                    across your supported advertising platforms.
                </p>
            </div>

            <div class="border border-gray-200 rounded-2xl p-8">
                <p class="text-4xl font-extrabold text-indigo-200">03</p>
                <h3 class="text-xl font-bold mt-6">Optimize</h3>
                <p class="text-gray-500 mt-3 leading-relaxed">
                    Use cleaner campaign data to make better budget,
                    targeting and conversion decisions.
                </p>
            </div>

        </div>
    </div>
</section>

<!-- Features -->
<section class="bg-surface py-24">
    <div class="max-w-7xl mx-auto px-6 grid md:grid-cols-2 gap-16 items-center">

        <div>
            <p class="text-brand font-bold text-sm uppercase tracking-widest">Why teams use it</p>
            <h2 class="text-4xl font-extrabold mt-4">Less noise in the funnel.</h2>
            <p class="text-gray-500 mt-5 leading-relaxed">
                AdPurity helps paid-media teams focus on traffic quality
                without introducing unnecessary complexity.
            </p>
        </div>

        <div class="grid sm:grid-cols-2 gap-5">

            <?php
            $features = [
                "Cleaner attribution",
                "Fewer fake leads",
                "Practical fraud signals",
                "GDPR and CCPA conscious",
                "Configurable thresholds",
                "Fast setup"
            ];

            foreach ($features as $feature):
            ?>
                <div class="bg-white p-5 rounded-xl border border-gray-100 flex items-center gap-3">
                    <span class="text-green-600 font-bold">✓</span>
                    <span class="font-semibold text-sm"><?= htmlspecialchars($feature) ?></span>
                </div>
            <?php endforeach; ?>

        </div>
    </div>
</section>

<!-- FAQ -->
<section class="py-24">
    <div class="max-w-3xl mx-auto px-6">

        <div class="text-center mb-12">
            <p class="text-brand font-bold text-sm uppercase tracking-widest">FAQ</p>
            <h2 class="text-4xl font-extrabold mt-4">Frequently asked questions</h2>
            <p class="text-gray-500 mt-4">
                Quick answers about click fraud, how AdPurity works,
                and what to expect after connecting your campaigns.
            </p>
        </div>

        <?php
        $faqs = [
            "What is click fraud?" =>
                "Click fraud occurs when advertising clicks are generated without genuine buying intent, often through bots, competitors or automated activity.",

            "How does AdPurity detect click fraud?" =>
                "AdPurity analyzes click patterns, repeat visits, IP activity, user agents and engagement signals to identify suspicious traffic.",

            "How quickly does AdPurity start protecting my campaigns?" =>
                "Once your website tracking script is installed and configured, AdPurity can begin collecting and analyzing eligible traffic.",

            "Will AdPurity affect my legitimate traffic?" =>
                "AdPurity uses configurable detection rules and risk scoring to help distinguish suspicious activity from normal visitors.",

            "Do I need technical knowledge to use AdPurity?" =>
                "Basic installation involves adding a lightweight tracking script to your website. The dashboard is designed to make monitoring straightforward."
        ];

        foreach ($faqs as $question => $answer):
        ?>

        <details class="border-b border-gray-200 py-5 group">
            <summary class="flex justify-between items-center cursor-pointer font-semibold list-none">
                <?= htmlspecialchars($question) ?>
                <span class="text-brand text-xl group-open:rotate-45 transition">+</span>
            </summary>

            <p class="text-gray-500 mt-4 leading-relaxed text-sm">
                <?= htmlspecialchars($answer) ?>
            </p>
        </details>

        <?php endforeach; ?>

    </div>
</section>

<!-- CTA -->
<section class="bg-ink text-white py-24">
    <div class="max-w-4xl mx-auto px-6 text-center">

        <p class="text-indigo-300 font-bold text-sm uppercase tracking-widest">
            Built for lean paid-media teams
        </p>

        <h2 class="text-4xl md:text-5xl font-extrabold mt-5">
            Cleaner clicks. Cleaner spend.
        </h2>

        <p class="text-gray-300 mt-6 leading-relaxed max-w-2xl mx-auto">
            Works with Google, Meta and Microsoft Ads.
            Install the script, review the signals and tighten your
            traffic rules without adding another heavy workflow.
        </p>

        <a href="pricing.php"
           class="inline-block bg-brand text-white px-8 py-4 rounded-xl font-bold mt-9 hover:bg-indigo-600 transition">
            Protect your budget
        </a>

    </div>
</section>

<!-- Footer -->
<footer class="bg-white pt-16 pb-8">
    <div class="max-w-7xl mx-auto px-6">

        <div class="grid sm:grid-cols-2 lg:grid-cols-5 gap-10 pb-14">

            <div class="lg:col-span-2">
                <a href="index.php" class="text-2xl font-extrabold">
                    Ad<span class="text-brand">Purity</span>
                </a>

                <p class="text-sm text-gray-500 mt-5 max-w-sm leading-relaxed">
                    Lightweight ad fraud protection for cleaner clicks,
                    cleaner leads and cleaner campaign decisions.
                </p>
            </div>

            <div>
                <h4 class="font-bold mb-5">Product</h4>
                <div class="space-y-3 text-sm text-gray-500">
                    <a href="pricing.php" class="block hover:text-brand">Pricing</a>
                    <a href="#how-it-works" class="block hover:text-brand">How it works</a>
                    <a href="tools.php" class="block hover:text-brand">Free tools</a>
                    <a href="calculator.php" class="block hover:text-brand">Calculator</a>
                </div>
            </div>

            <div>
                <h4 class="font-bold mb-5">Resources</h4>
                <div class="space-y-3 text-sm text-gray-500">
                    <a href="resources.php" class="block hover:text-brand">All resources</a>
                    <a href="blog.php" class="block hover:text-brand">Blog</a>
                    <a href="platforms.php" class="block hover:text-brand">Platforms</a>
                    <a href="use-cases.php" class="block hover:text-brand">Use cases</a>
                </div>
            </div>

            <div>
                <h4 class="font-bold mb-5">Company</h4>
                <div class="space-y-3 text-sm text-gray-500">
                    <a href="about.php" class="block hover:text-brand">About</a>
                    <a href="contact.php" class="block hover:text-brand">Contact</a>
                    <a href="affiliates.php" class="block hover:text-brand">Affiliates</a>
                    <a href="privacy.php" class="block hover:text-brand">Privacy</a>
                    <a href="terms.php" class="block hover:text-brand">Terms</a>
                </div>
            </div>

        </div>

        <div class="border-t border-gray-100 pt-8 flex flex-col md:flex-row justify-between gap-4 text-sm text-gray-500">
            <p>© <?= date('Y') ?> AdPurity. All rights reserved.</p>

            <div class="flex gap-6">
                <a href="privacy.php" class="hover:text-brand">Privacy</a>
                <a href="terms.php" class="hover:text-brand">Terms</a>
                <a href="contact.php" class="hover:text-brand">Support</a>
            </div>
        </div>

    </div>
</footer>

<script>
    const menuBtn = document.getElementById('menuBtn');
    const mobileMenu = document.getElementById('mobileMenu');

    menuBtn.addEventListener('click', () => {
        mobileMenu.classList.toggle('hidden');
    });
</script>

</body>
</html>
