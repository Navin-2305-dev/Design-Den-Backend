'use strict';

// The admin editor and API validation share this list of supported settings.
const definitions = [];
function field(key, group, label, value, kind = 'text') {
    definitions.push({ key, group, label, value, kind });
}
field('store.name', 'Store information', 'Store name', 'Design Den');
field('store.tagline', 'Store information', 'Footer tagline', "Chennai's favourite crochet studio. Turning your ideas into heirlooms, one stitch at a time. Since 2026.");
field('store.address', 'Store information', 'Public address', '12, Main Road, Chennai, Tamil Nadu');
field('store.whatsapp', 'Store information', 'WhatsApp number including country code', '919360970915', 'phone');
field('store.instagram', 'Store information', 'Instagram handle or profile URL', 'design_den_studio', 'instagram');
field('store.youtube', 'Store information', 'YouTube URL', '', 'url');
field('store.pinterest', 'Store information', 'Pinterest URL', '', 'url');
field('store.logo', 'Store information', 'Store logo image URL (blank uses the original artwork)', '', 'url');
field('shipping.freeAbove', 'Shipping & pricing', 'Free shipping from (₹)', 999, 'money');
field('shipping.fee', 'Shipping & pricing', 'Shipping fee (₹)', 99, 'money');
field('shipping.days', 'Shipping & pricing', 'Estimated delivery days', 2, 'days');
field('shipping.cod', 'Shipping & pricing', 'Cash on delivery', 'Yes', 'toggle');
field('pricing.tax', 'Shipping & pricing', 'Recorded tax rate (%) — reference only. Checkout uses the entered product price', 0, 'rate');
field('coupons.enabled', 'Promotions', 'Accept coupon codes at checkout', 'Yes', 'toggle');
field('marquee.enabled', 'Scrolling banner', 'Show scrolling banner', 'Yes','toggle');
field('marquee.items', 'Scrolling banner', 'Banner messages (one per line, clear to hide)', 'Crafted with love 🧶\nCustom crochet gifts 🎁\nbulk orders open 💜\nshipping worldwide 🌍', 'lines');
field('admin.name', 'Admin profile', 'Admin display name', 'Admin');
field('catalog.categories', 'Product categories', 'Categories (one per line: stable ID | display name)', 'yarn | Yarn Skeins\nkit | Amigurumi Kits\nhook | Hooks & Tools\nToy | Crochet Companion\nAccessories | Baby Accessories\nKeychains | Keychains\nflower | Petal Stories\ndaily | Daily Accessories','categories');
field('email.greeting', 'Registration email', 'Greeting below the customer name', "We're so thrilled to have you join the Design Den family!");
field('email.intro', 'Registration email', 'Introduction', "Whether you're a seasoned crafter or just picking up your first hook, you've found the right place.");
field('email.subject', 'Registration email', 'Subject (use {name} and {store})', 'Welcome to {store}, {name}! 🌸');
field("copy.navigation.logo-subtitle-1", "Navigation", "Logo subtitle 1", "Chennai • Since 2026");
field("copy.navigation.navigation-link-1", "Navigation", "Navigation link 1", "Our Products");
field("copy.navigation.navigation-link-2", "Navigation", "Navigation link 2", "Patterns");
field("copy.navigation.navigation-link-3", "Navigation", "Navigation link 3", "Gallery");
field("copy.navigation.navigation-link-4", "Navigation", "Navigation link 4", "Why Us");
field("copy.navigation.navigation-link-5", "Navigation", "Navigation link 5", "Custom Orders");
field("copy.mobile-menu.menu-link-1", "Mobile menu", "Menu link 1", "🧶 Shop Yarns & Kits");
field("copy.mobile-menu.menu-link-2", "Mobile menu", "Menu link 2", "📜 Patterns");
field("copy.mobile-menu.menu-link-3", "Mobile menu", "Menu link 3", "📸 Gallery");
field("copy.mobile-menu.menu-link-4", "Mobile menu", "Menu link 4", "💖 Why Design Den");
field("copy.mobile-menu.menu-link-5", "Mobile menu", "Menu link 5", "🧵 Custom Orders");
field("copy.mobile-menu.menu-link-6", "Mobile menu", "Menu link 6", "🔍 Search");
field("copy.mobile-menu.menu-link-7", "Mobile menu", "Menu link 7", "👤 My Account");
field("copy.hero.badge-1", "Hero", "Badge 1", "Handcrafted with Love in Tamil Nadu");
field("copy.hero.headline-1", "Hero", "Headline, first line", "Where Every");
field("copy.hero.headline-3", "Hero", "Headline, last line", "Tells a Story");
field("copy.hero.headline-2", "Hero", "Headline, italic line", "Stitch");
field("copy.hero.introduction-1", "Hero", "Introduction 1", "Handcrafted with heart, inspired by tradition and made to last - discover premium yarns, unique crochet creations and patterns that turn your imagination into art.");
field("copy.hero.button-1", "Hero", "Button 1", "Shop Now");
field("copy.hero.button-2", "Hero", "Button 2", "10+ Patterns");
field("copy.hero.button-3", "Hero", "Button 3", "Custom Order ✦");
field("copy.hero.statistic-1", "Hero", "Order count", "50+");
field("copy.hero.statistic-2", "Hero", "Order count label", "Order Counts");
field("copy.hero.statistic-3", "Hero", "Pattern count", "10+");
field("copy.hero.statistic-4", "Hero", "Pattern count label", "Pattern Designs");
field("copy.hero.statistic-5", "Hero", "Live product count label", "Crochet Products");
field("copy.hero.scroll-label-1", "Hero", "Scroll label 1", "Scroll");
field("copy.shop.eyebrow-1", "Shop", "Eyebrow 1", "Fresh Drops from Chennai");
field("copy.shop.heading-1", "Shop", "Heading 1", "Yarns & Kits That");
field("copy.shop.heading-2", "Shop", "Heading 2", "Feel Like a Hug");
field("copy.patterns.eyebrow-1", "Patterns", "Eyebrow 1", "Instant Download • Made in Tamil Nadu");
field("copy.patterns.heading-1", "Patterns", "Heading 1", "Patterns That Make");
field("copy.patterns.heading-2", "Patterns", "Heading 2", "You Smile");
field("copy.patterns.introduction-1", "Patterns", "Introduction 1", "Explore patterns that inspire creativity and help you craft with confidence. Beginner-friendly to Advanced - all created with soul in our studio.");
field("copy.customer-reviews.eyebrow-1", "Customer reviews", "Eyebrow 1", "From Our Customers, With Love...");
field("copy.customer-reviews.heading-1", "Customer reviews", "Heading 1", "We hooked it.");
field("copy.customer-reviews.heading-2", "Customer reviews", "Heading 2", "They loved it.");
field("copy.gallery.eyebrow-1", "Gallery", "Eyebrow 1", "Made by You • Shared with Love");
field("copy.gallery.heading-1", "Gallery", "Heading 1", "The Design Den");
field("copy.gallery.heading-2", "Gallery", "Heading 2", "Gallery");
field("copy.gallery.instagram-action-1", "Gallery", "Instagram action 1", "Follow");
field("copy.why-us.icon-1", "Why us", "Icon 1", "❤️‍🔥");
field("copy.why-us.card-title-1", "Why us", "Card title 1", "Handmade with heart ❤️");
field("copy.why-us.card-description-1", "Why us", "Card description 1", "Every piece is carefully crocheted with love, patience, and attention to detail - no mass production, only personal craftsmanship.");
field("copy.why-us.icon-2", "Why us", "Icon 2", "🧶");
field("copy.why-us.card-title-2", "Why us", "Card title 2", "Customisation your way");
field("copy.why-us.card-description-2", "Why us", "Card description 2", "From colors to designs, we create pieces that match your ideas and make them uniquely yours.");
field("copy.why-us.icon-3", "Why us", "Icon 3", "💰");
field("copy.why-us.card-title-3", "Why us", "Card title 3", "Quality at affordable prices");
field("copy.why-us.card-description-3", "Why us", "Card description 3", "Beautiful crochet creations made with premium yarn, while keeping pricing reasonable and accessible.");
field("copy.custom-orders.eyebrow-1", "Custom orders", "Eyebrow 1", "Your Vision • Our Hooks");
field("copy.custom-orders.heading-1", "Custom orders", "Heading 1", "Commission a");
field("copy.custom-orders.heading-2", "Custom orders", "Heading 2", "Custom Design");
field("copy.custom-orders.introduction-1", "Custom orders", "Introduction 1", "Tell us your dream project. Our Chennai designers will create something uniquely yours.");
field("copy.custom-orders.service-icon-1", "Custom orders", "Service icon 1", "📐");
field("copy.custom-orders.service-title-1", "Custom orders", "Service title 1", "Custom Pattern Only");
field("copy.custom-orders.service-description-1", "Custom orders", "Service description 1", "A PDF + video tutorial designed just for you. 3–5 day turnaround from our Chennai studio.");
field("copy.custom-orders.action-label-1", "Custom orders", "Action label 1", "Get a Quote →");
field("copy.custom-orders.service-icon-2", "Custom orders", "Service icon 2", "🧸");
field("copy.custom-orders.service-title-2", "Custom orders", "Service title 2", "Fully Crocheted Piece");
field("copy.custom-orders.service-description-2", "Custom orders", "Service description 2", "We make it for you — ready to gift. Perfect for weddings, baby showers & birthdays.");
field("copy.custom-orders.action-label-2", "Custom orders", "Action label 2", "Get a Quote →");
field("copy.custom-orders.service-icon-3", "Custom orders", "Service icon 3", "📅");
field("copy.custom-orders.service-title-3", "Custom orders", "Service title 3", "1-on-1 Workshop");
field("copy.custom-orders.service-description-3", "Custom orders", "Service description 3", "Zoom or in-person at our Chennai studio. Learn at your own pace with personal guidance.");
field("copy.custom-orders.action-label-3", "Custom orders", "Action label 3", "Get a Quote →");
field("copy.review-invitation.heading-1", "Review invitation", "Heading 1", "Share Your");
field("copy.review-invitation.heading-2", "Review invitation", "Heading 2", "Story");
field("copy.review-invitation.invitation-1", "Review invitation", "Invitation 1", "Loved something from Design Den? We'd be honoured to hear from you.");
field("copy.review-invitation.invitation-2", "Review invitation", "Invitation 2", "Your review helps our Chennai community grow. ♡");
field("copy.footer.column-heading-1", "Footer", "Column heading 1", "Shop");
field("copy.footer.column-heading-2", "Footer", "Column heading 2", "Designs");
field("copy.footer.footer-link-1", "Footer", "Footer link 1", "Free Patterns");
field("copy.footer.footer-link-2", "Footer", "Footer link 2", "Exclusive Collection");
field("copy.footer.footer-link-3", "Footer", "Footer link 3", "Custom Commissions");
field("copy.footer.copyright-1", "Footer", "Copyright 1", "© 2026 Design Den · All stitches reserved · Chennai, Tamil Nadu");
for (const [id,label] of Object.entries({hero:'Hero', 'shop-section':'Shop', patterns:'Patterns', testimonials:'Customer reviews', community:'Gallery','why-us':'Why us',custom:'Custom orders','testi-collector':'Review invitation'})) {
    field('section.'+id, 'Section visibility', 'Show '+label, 'Yes','toggle');
}
const byKey = new Map(definitions.map(item => [item.key, item]));
const defaults = Object.fromEntries(definitions.map(({key,value}) => [key,value]));
const emptyPromotion = { couponId:'', message:'', banner:false, cart:false, marquee:false, email:false };
const placements = ['banner','cart','marquee','email'];
function normalizeSetting(key, raw) {
    if (key === 'promotion') {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Invalid promotion');
        const { couponId, message } = raw;
        if (typeof couponId !== 'string' || (couponId && !/^[a-f0-9]{24}$/i.test(couponId))) throw new Error('Select a coupon');
        if (typeof message !== 'string' || message.length > 300) throw new Error('Offer text is limited to 300 characters');
        if (placements.some(place => typeof raw[place] !== 'boolean')) throw new Error('Invalid promotion placement');
        return Object.fromEntries(Object.keys(emptyPromotion).map(k => [k, k === 'message' ? message.trim() : raw[k]]));
    }
    const item = byKey.get(key);
    if (!item) throw new Error('Unknown store setting');
    if (typeof raw !== 'string' && typeof raw !== 'number') throw new Error('Invalid value for ' + item.label);
    const value = String(raw).trim();
    if (['money','days','rate'].includes(item.kind)) {
        const n = Number(value);
        if (!value || !Number.isFinite(n) || n < 0 || n > 1e7 || (item.kind === 'rate' && n > 100) || (item.kind === 'days' && (!Number.isInteger(n) || n < 1))) throw new Error('Enter a valid value for ' + item.label);
        return n;
    }
    if (item.kind === 'toggle' && !['Yes','No'].includes(value)) throw new Error('Choose Yes or No');
    if (item.kind === 'phone' && value && (!/^[+\d ()-]+$/.test(value) || !/^\d{7,15}$/.test(value.replace(/\D/g,'')))) throw new Error('Enter a WhatsApp number with country code');
    if (item.kind === 'instagram' && value) {
        const handle = value.replace(/^https?:\/\/(?:www\.)?instagram\.com\//i,'').replace(/^@/,'').replace(/\/$/,'');
        if (!/^[a-z0-9._]{1,30}$/i.test(handle)) throw new Error('Enter an Instagram profile URL or handle');
        return handle;
    }
    if (item.kind === 'url' && value) {
        let url; try { url = new URL(value); } catch {}
        if (!url || url.protocol !== 'https:' || url.username || url.password) throw new Error('Enter an HTTPS URL for ' + item.label);
    }
    if (item.kind === 'categories') {
        const ids = new Set();
        for (const line of value.split('\n')) {
            const match = /^\s*([a-zA-Z0-9_-]{1,40})\s*\|\s*([^|\n]{1,100})\s*$/.exec(line);
            if (!match || ids.has(match[1]) || Object.hasOwn(Object.prototype,match[1])) throw new Error('Each category needs a unique ID and a display name');
            ids.add(match[1]);
        }
    }
    if (value.length > (['lines','categories'].includes(item.kind) ? 8000 : 1500)) throw new Error(item.label + ' is too long');
    if (['store.name','email.subject'].includes(key) && !value) throw new Error(item.label + ' is required');
    return value;
}
function effectiveSettings(rows) {
    const values = { ...defaults, promotion:{...emptyPromotion} };
    for (const {key,value} of rows) {
        if (!byKey.has(key) && key !== 'promotion') continue;
        try { values[key] = normalizeSetting(key, value); } catch { /* Older installations used blank strings for numeric defaults. */ }
    }
    return values;
}
function couponProblem(coupon, subtotal, now = new Date()) {
    if (!coupon || coupon.status !== 'Active') return 'Invalid or inactive coupon';
    if (coupon.expires && new Date(coupon.expires) <= now) return 'Coupon has expired';
    if (coupon.maxUses != null && coupon.usedCount >= coupon.maxUses) return 'Coupon usage limit reached';
    if (subtotal != null && coupon.min > subtotal) return 'Minimum order ₹' + coupon.min + ' required';
    return null;
}
function discountFor(coupon, subtotal) {
    const amount = coupon.type === 'pct' ? Math.round(subtotal * coupon.val / 100) : coupon.val;
    return Math.max(0, Math.min(subtotal, amount));
}
function couponAvailability(now = new Date()) {
    return {status:'Active', $and:[{$or:[{expires:null},{expires:{$gt:now}}]},{$or:[{maxUses:null},{$expr:{$lt:[{$ifNull:['$usedCount',0]},'$maxUses']}}]}]};
}
function promotionFor(config, coupon) {
    const promotion = config.promotion;
    if (config['coupons.enabled'] !== 'Yes' || !promotion.couponId || couponProblem(coupon) || !placements.some(p => promotion[p])) return null;
    const discount = coupon.type === 'pct' ? coupon.val + '%' : '₹' + coupon.val;
    const message = promotion.message || (discount + ' off' + (coupon.min ? ' on orders from ₹' + coupon.min : ''));
    return { ...promotion, code:coupon.code, message, expires:coupon.expires || null };
}
function cleanLegacyMarquee(value) {
    if (typeof value !== 'string') return value;
    return value.split(/\r?\n/).filter(line => !/\bWELCOME10\b|first\s+(?:5|five)\s+orders.{0,40}10\s*%/i.test(line)).join('\n');
}
module.exports = { definitions, defaults, normalizeSetting, effectiveSettings, emptyPromotion, couponProblem, discountFor, couponAvailability, promotionFor, cleanLegacyMarquee };
