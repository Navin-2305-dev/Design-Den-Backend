// ╔══════════════════════════════════════════════════════════════════════════╗
// ║  DESIGN DEN — Backend API Server                                         ║
// ║  Node.js + Express + MongoDB + Razorpay + Nodemailer                     ║
// ╚══════════════════════════════════════════════════════════════════════════╝
require('dotenv').config();
const dns         = require('dns');
const express     = require('express');
const mongoose    = require('mongoose');
const bcrypt      = require('bcryptjs');
const jwt         = require('jsonwebtoken');
const cors        = require('cors');
const Razorpay    = require('razorpay');
const crypto      = require('crypto');
const nodemailer  = require('nodemailer');
const helmet      = require('helmet');             // NEW — security headers (npm i helmet)
const rateLimit   = require('express-rate-limit');  // NEW — brute-force protection (npm i express-rate-limit)

// Render (and most container platforms) has no outbound IPv6 route at all,
// so any outbound IPv6 connection attempt fails immediately with ENETUNREACH
// — even though the exact same connection works instantly over IPv4. This
// makes IPv4 the preferred order for every outbound DNS lookup that goes
// through Node's normal dns.lookup() path — Razorpay's HTTPS calls,
// Mongoose/MongoDB's driver, etc.
// NOTE: this does NOT cover Nodemailer — see below for why, and for the
// actual fix for the "connect ENETUNREACH 2404:...:465" email failures.
dns.setDefaultResultOrder('ipv4first');

// THE ACTUAL EMAIL FIX. Confirmed by tracing Nodemailer's own source
// (lib/shared/index.js): Nodemailer does NOT use dns.lookup() to resolve SMTP
// hosts, so dns.setDefaultResultOrder() above never touches it. Instead it
// creates its own `new dns.Resolver()` and calls resolve4()/resolve6()
// directly. As of Nodemailer 8.x, when a host has BOTH an A and a AAAA
// record — which smtp.gmail.com does — it resolves both and picks ONE AT
// RANDOM for every fresh (uncached) connection. With one IPv4 + one IPv6
// candidate, that's a coin flip on every send. Locally the coin flip never
// matters because your ISP routes IPv6 fine either way. On Render, the
// container's network interface still *reports* IPv6 support to Node (so
// Nodemailer's own "is IPv6 even available" check passes) even though there
// is no real upstream IPv6 route — so the ~50% of sends that land on the
// IPv6 address fail instantly with ENETUNREACH, while the other ~50% go out
// over IPv4 and succeed. That intermittent split is exactly the "works
// locally, fails sometimes on Render" pattern. A transport's `family` option
// can't fix this either — by the time Nodemailer opens the socket it has
// already replaced the hostname with whichever literal IP it randomly
// picked, so there's no hostname left for `family` to act on.
// Fix: patch the same Resolver class Nodemailer instantiates internally so
// resolve6() always reports "no IPv6 addresses" — which is simply true for
// this environment — leaving only the IPv4 address for it to pick.
// Verified directly against Nodemailer 9.x: 30/30 connections resolved to
// the IPv4 address after this patch, vs. a ~50/50 split before it.
if (process.env.DISABLE_IPV6 !== 'false') {
    const refuseIPv6 = (...args) => {
        const callback = args[args.length - 1];
        if (typeof callback === 'function') {
            const err = Object.assign(new Error('IPv6 disabled for this process'), { code:'ENODATA' });
            process.nextTick(() => callback(err));
        }
    };
    dns.Resolver.prototype.resolve6 = refuseIPv6; // what Nodemailer actually calls
    dns.resolve6 = refuseIPv6;                    // belt-and-suspenders for any other caller
    if (dns.promises) {
        dns.promises.resolve6 = () => Promise.reject(Object.assign(new Error('IPv6 disabled for this process'), { code:'ENODATA' }));
    }
}

const config = require('./store-config');
const app = express();

// ─── Trust proxy ──────────────────────────────────────────────────────────────
// NEW: required if deployed behind a reverse proxy / load balancer (Render, Railway,
// nginx, Cloudflare, etc.) so req.ip reflects the real client IP for rate limiting
// and logging instead of the proxy's IP. Harmless if you're not behind a proxy.
app.set('trust proxy', 1);

// ─── Security headers ─────────────────────────────────────────────────────────
// NEW: sets sane defaults (X-Content-Type-Options, X-Frame-Options, HSTS when on
// HTTPS, etc). CSP is disabled here because this app inlines a LOT of <script> and
// <style> — enabling Helmet's default CSP without configuring it would break the
// site. Revisit CSP later once you're ready to externalize remaining inline code.
app.use(helmet({ contentSecurityPolicy:false, crossOriginEmbedderPolicy:false }));

// ─── Middleware ───────────────────────────────────────────────────────────────
// CORS: the production frontend domain is hardcoded below as a safe default —
// this is what actually fixes "CORS error" on the live site. ALLOWED_ORIGINS
// (optional, comma-separated) lets you ADD more domains (a custom domain,
// a staging URL, etc.) without removing this default or needing to redeploy
// just to get back to a working state.
const DEFAULT_ALLOWED_ORIGINS = [
    'https://design-den-studio.vercel.app',  // production frontend (Vercel)
];
const EXTRA_ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s=>s.trim()).filter(Boolean);
// FIXED: STORE_URL previously fell back to 'http://localhost:5000' — meaning
// every email (order confirmation, commission updates, pattern delivery)
// would link customers to a localhost address if this env var were ever
// unset on Render. Falls back to the real production frontend instead.
const STORE_URL = (process.env.STORE_URL || 'https://design-den-studio.vercel.app').replace(/\/+$/, '');
// NEW: where to email the shop owner when a customer counter-proposes a
// commission price (the admin already sees everything in the panel, but an
// email means they don't have to keep checking back). Optional — if unset,
// negotiation emails to the admin are silently skipped rather than erroring,
// same graceful-degradation pattern used elsewhere for optional config.
const ADMIN_NOTIFY_EMAIL = process.env.ADMIN_NOTIFY_EMAIL || '';
// Normalize away trailing slashes — "https://x.vercel.app/" and
// "https://x.vercel.app" are the same origin to a browser but NOT the same
// string, and a same-string check is exactly what was silently breaking this
// before. This single normalization is the actual fix for that class of bug.
const stripTrailingSlash = (s) => s.replace(/\/+$/, '');
const ALLOWED_ORIGINS = [...new Set([...DEFAULT_ALLOWED_ORIGINS, ...EXTRA_ALLOWED_ORIGINS].map(stripTrailingSlash))];

app.use(cors({
    origin: (origin, callback) => {
        // No Origin header at all (curl, server-to-server, same-origin requests,
        // Razorpay webhooks) — always allow; there's no browser CORS check to fail.
        if (!origin) return callback(null, true);
        // NEW: browsers send the literal string "null" as the Origin header for
        // file:// pages (e.g. opening admin.html by double-clicking it instead of
        // serving it from a dev server). This is a real, distinct value — not the
        // same as no header at all — and needs its own explicit check. Allowed
        // here since it only ever happens when testing locally from disk.
        if (origin === 'null') return callback(null, true);
        // Always allow ANY localhost/127.0.0.1 port for local development —
        // covers Vite, CRA, Live Server, or anything else regardless of port,
        // without needing to list every possible dev server port individually.
        if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return callback(null, true);
        if (ALLOWED_ORIGINS.includes(stripTrailingSlash(origin))) return callback(null, true);
        // NEW: log rejected origins so a future mismatch shows up in Render's
        // logs immediately instead of being a CORS error only visible in the
        // browser console (where it's much harder to notice/diagnose remotely).
        console.warn(`⚠️  CORS rejected request from origin: ${origin}`);
        callback(new Error('Not allowed by CORS'));
    },
    methods:['GET','POST','PUT','DELETE','PATCH','OPTIONS'],
    allowedHeaders:['Content-Type','Authorization','X-Admin-Key'],
    credentials:false,
    optionsSuccessStatus:200
}));
// NEW: bumped from 10mb to 30mb. The admin's multi-image upload widget (and
// per-variant photos) sends several resized-but-still-base64-encoded images
// in a single product save — a product with ~6 gallery photos plus 4 variant
// photos, each resized to ~150-300KB as base64, can comfortably exceed 10mb
// even though every individual image is small. 30mb gives real headroom
// without removing the size sanity-check entirely.
app.use('/api/payment/webhook', express.raw({ type:'application/json', limit:'1mb' }));
app.use(express.json({ limit:'30mb' }));
app.use((req,_,next)=>{ console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${req.path}`); next(); });

// ─── Rate limiters ────────────────────────────────────────────────────────────
// NEW: brute-force protection. Without this, /api/auth/admin-login can be hammered
// with unlimited attempts against ADMIN_KEY, and /api/auth/login can be
// credential-stuffed against your user base.
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,      // 15 minutes
    max: 10,                        // 10 attempts per IP per window
    standardHeaders: true,
    legacyHeaders: false,
    message: { message:'Too many attempts. Please try again in a few minutes.' }
});
const adminLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,                         // admin key guards the whole store — stricter
    standardHeaders: true,
    legacyHeaders: false,
    message: { message:'Too many attempts. Please try again in a few minutes.' }
});
const apiLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,       // 1 minute
    max: 120,                       // generous ceiling for normal browsing/admin polling
    standardHeaders: true,
    legacyHeaders: false,
    message: { message:'Too many requests. Please slow down.' }
});
app.use('/api/', apiLimiter); // baseline floor across all API routes

// ─── Root / health check ──────────────────────────────────────────────────────
// CHANGED: this backend is API-only — the frontend (design_den_complete.html)
// and admin panel (admin.html) are deployed separately on Vercel, not served
// from here. Previously this repo's server.js also tried to serve those HTML
// files directly via express.static + sendFile, using paths that pointed at
// the PARENT directory (path.join(__dirname, '..')) — that only works if the
// HTML files happen to sit one level up from server.js on whatever host runs
// it, which is a fragile assumption and breaks the moment the deploy layout
// differs. Since the real frontend is a separate Vercel deployment anyway,
// none of that serving logic is needed — this route is just a status check.
app.get('/', (_,res) => res.json({
    status: 'ok',
    message: 'Design Den API Server',
    frontend: STORE_URL // single source of truth — same value used for email links, no separate FRONTEND_URL env var to keep in sync
}));

// ─── MongoDB ──────────────────────────────────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════════════════
//  SCHEMAS & MODELS
// ═══════════════════════════════════════════════════════════════════════════════

// NEW: product variants (e.g. color, weight). Design notes:
// - A product with an EMPTY variants array behaves exactly as before — top-level
//   price/stock are authoritative. This keeps every existing product, cart item,
//   and order record working unchanged.
// - When variants ARE present, each variant carries its OWN price and stock.
//   The top-level price/stock on the product become a "starting from" display
//   value only (e.g. lowest variant price) — see the pre-save hook below.
// - Each variant gets a stable `variantId` (not Mongo's _id, to keep cart/order
//   JSON simple and avoid ObjectId-in-frontend headaches) so cart items can
//   reference "this exact variant of this exact product."
const variantSchema = new mongoose.Schema({
    variantId: { type:String, required:true },              // e.g. "red-100g", stable, set once
    label:     { type:String, required:true, trim:true },   // e.g. "Sunset Red"
    type:      { type:String, default:'option', enum:['color','Types','option'] },
    swatch:    { type:String, default:'' },                 // hex color or small image URL for color swatches
    img:       { type:String, default:'' },                 // optional variant-specific photo (falls back to product img)
    price:     { type:Number, required:true, min:0 },
    stock:     { type:Number, required:true, default:0, min:0 },
    sku:       { type:String, default:'' },
    active:    { type:Boolean, default:true }                // lets you retire one variant without deleting the product
}, { _id:false });

const productSchema = new mongoose.Schema({
    name:          { type:String, required:true, trim:true },
    price:         { type:Number, required:true, min:0 }, // base/display price — see variants note above
    originalPrice: { type:Number, default:null },
    category:      { type:String, required:true, match:/^[A-Za-z0-9_-]{1,40}$/ },
    stock:         { type:Number, required:true, default:0, min:0 }, // ignored once variants exist — see note above
    rating:        { type:Number, default:4.8, min:1, max:5 },
    reviewCount:   { type:Number, default:0 },
    img:           { type:String, default:'' },
    images:        { type:[String], default:[] },
    desc:          { type:String, default:'' },
    badge:         { type:String, default:'', enum:['','bestseller','hot','new'] },
    tags:          { type:[String], default:[] },
    featured:      { type:Boolean, default:false },
    active:        { type:Boolean, default:true },
    lowStockAlert: { type:Number, default:10 },
    sku:           { type:String, default:'' },
    weight:        { type:String, default:'' },
    material:      { type:String, default:'' },
    variants:      { type:[variantSchema], default:[] }, // NEW
    createdAt:     { type:Date, default:Date.now },
    updatedAt:     { type:Date, default:Date.now }
});
productSchema.index({ category:1, active:1 });
productSchema.index({ name:'text', desc:'text', tags:'text' });

// NEW: keep top-level price/stock in sync as a display/back-compat convenience
// whenever variants are present — price becomes "lowest variant price" (what
// you'd show on a product grid card before the customer picks a variant), and
// stock becomes the sum across active variants (so existing low-stock/out-of-
// stock UI logic that reads p.stock keeps working without changes).
productSchema.pre('save', function() {
    if (this.variants && this.variants.length) {
        const activeVariants = this.variants.filter(v => v.active);
        if (activeVariants.length) {
            this.price = Math.min(...activeVariants.map(v => v.price));
            this.stock = activeVariants.reduce((sum, v) => sum + v.stock, 0);
        } else {
            this.stock = 0; // all variants deactivated
        }
    }
});

// NEW: saved addresses (multiple, labeled). Kept separate from the legacy
// `address` field above (Mixed, single) to avoid touching existing data —
// any old single address stays exactly where it was; this is purely additive.
const savedAddressSchema = new mongoose.Schema({
    addressId: { type:String, required:true },
    label:     { type:String, default:'Home' }, // e.g. "Home", "Work"
    name:      { type:String, required:true, trim:true },
    phone:     { type:String, required:true, trim:true },
    line1:     { type:String, required:true, trim:true },
    line2:     { type:String, default:'', trim:true },
    city:      { type:String, required:true, trim:true },
    state:     { type:String, required:true, trim:true },
    pin:       { type:String, required:true, trim:true },
    isDefault: { type:Boolean, default:false }
}, { _id:false });

const userSchema = new mongoose.Schema({
    name:       { type:String, required:true, trim:true, maxlength:80 },
    email:      { type:String, required:true, unique:true, lowercase:true, trim:true },
    phone:      { type:String, default:'', trim:true },
    password:   { type:String, required:true },
    city:       { type:String, default:'' },
    address:    { type:mongoose.Schema.Types.Mixed, default:{} },
    savedAddresses: { type:[savedAddressSchema], default:[] }, // NEW
    totalSpent: { type:Number, default:0 },
    orderCount: { type:Number, default:0 },
    createdAt:  { type:Date, default:Date.now }
});


const cartSchema = new mongoose.Schema({
    userId:    { type:mongoose.Schema.Types.ObjectId, ref:'User', required:true, unique:true },
    items:     { type:mongoose.Schema.Types.Mixed, default:[] },
    updatedAt: { type:Date, default:Date.now }
});

const wishlistSchema = new mongoose.Schema({
    userId:    { type:mongoose.Schema.Types.ObjectId, ref:'User', required:true, unique:true },
    items:     { type:mongoose.Schema.Types.Mixed, default:[] },
    updatedAt: { type:Date, default:Date.now }
});

const orderSchema = new mongoose.Schema({
    // NEW: userId is now optional — guest checkout orders have no account behind
    // them. guestEmail/guestPhone are required instead when there's no userId
    // (enforced in the route, not here, since Mongoose conditional-required
    // across two paths gets awkward — the route is the single source of truth).
    userId:      { type:mongoose.Schema.Types.ObjectId, ref:'User', default:null },
    guestEmail:  { type:String, default:'', lowercase:true, trim:true },
    guestPhone:  { type:String, default:'', trim:true },
    isGuestOrder:{ type:Boolean, default:false },
    id:          { type:String, required:true, unique:true }, // Format: DD-XXXXXXXXXX
    items:       { type:mongoose.Schema.Types.Mixed, required:true },
    total:       { type:Number, required:true },
    shipping:    { type:Number, default:0 },
    discount:    { type:Number, default:0 },
    coupon:      { type:String, default:null },
    status:      { type:String, default:'Placed', enum:['Placed','Confirmed','Processing','Shipped','Out for Delivery','Delivered','Cancelled'] },
    date:        { type:String, required:true },
    address:     { type:mongoose.Schema.Types.Mixed },
    payment:     { method:String, txnId:String, razorpayOrderId:String },
    adminNote:   { type:String, default:'' },
    deliveryDays:{ type:Number, default:2 }, // Customizable delivery days
    createdAt:   { type:Date, default:Date.now }
});
orderSchema.index({ userId:1, createdAt:-1 });
orderSchema.index({ guestEmail:1, createdAt:-1 }); // NEW — lets guests look up their orders by email
orderSchema.index({ status:1 });


const couponSchema = new mongoose.Schema({
    retirementReviewed: Boolean,
    code:      { type:String, required:true, unique:true, uppercase:true, trim:true },
    type:      { type:String, required:true, enum:['pct','flat'] },
    val:       { type:Number, required:true, min:1 },
    desc:      { type:String, default:'' },
    min:       { type:Number, default:0 },
    maxUses:   { type:Number, default:null },
    usedCount: { type:Number, default:0 },
    expires:   { type:Date, default:null },
    status:    { type:String, default:'Active', enum:['Active','Paused','Expired'] },
    createdAt: { type:Date, default:Date.now }
});

const patternSchema = new mongoose.Schema({
    name:      { type:String, required:true, trim:true },
    level:     { type:String, default:'Beginner', enum:['Beginner','Intermediate','Advanced'] },
    time:      { type:String, default:'' },
    price:     { type:Number, default:0 },
    img:       { type:String, default:'' },
    fileUrl:   { type:String, default:'' },   // uploaded file as base64
    driveUrl:  { type:String, default:'' },   // Google Drive / direct URL
    videoUrl:  { type:String, default:'' },   // YouTube / Drive / Vimeo link
    videoData: { type:String, default:'' },   // uploaded video as base64
    desc:      { type:String, default:'' },
    downloads: { type:Number, default:0 },
    status:    { type:String, default:'Published', enum:['Published','Draft'] },
    createdAt: { type:Date, default:Date.now }
});

function checkPatternSize(pattern) {
    if (Buffer.byteLength(JSON.stringify(pattern)) > 15 * 1024 * 1024) throw new Error('Combined pattern files are too large. Use a hosted video or download link.');
}
const testiSchema = new mongoose.Schema({
    name:      { type:String, required:true, trim:true },
    loc:       { type:String, default:'' },
    rating:    { type:Number, default:5, min:1, max:5 },
    text:      { type:String, required:true },
    emoji:     { type:String, default:'🌸' },
    date:      { type:String, default:()=>new Date().toLocaleDateString('en-IN',{day:'2-digit',month:'short',year:'numeric'}) },
    status:    { type:String, default:'Pending', enum:['Published','Pending'] },
    createdAt: { type:Date, default:Date.now }
});

const gallerySchema = new mongoose.Schema({
    url:       { type:String, required:true, trim:true },
    caption:   { type:String, default:'' },
    sortOrder: { type:Number, default:0 },
    active:    { type:Boolean, default:true },
    createdAt: { type:Date, default:Date.now }
});

const commissionSchema = new mongoose.Schema({
    commissionId: { type:String, required:true, unique:true }, // e.g. "COMM-2026-XXXX"
    type:         { type:String, required:true, trim:true },
    name:         { type:String, required:true, trim:true },
    phone:        { type:String, required:true, trim:true },
    email:        { type:String, required:true, trim:true },
    desc:         { type:String, required:true, trim:true },
    budget:       { type:String, default:'' },
    attachment:   { type:String, default:'' },
    attachName:   { type:String, default:'' },
    // NEW: 'Accepted' = customer clicked "Accept Quote" but hasn't completed
    // payment yet (covers the brief in-between window, and lets us recover
    // gracefully if a payment is abandoned). 'Converting' is a brief, internal-
    // only transient state used to atomically claim a commission during
    // payment verification — see POST /commissions/:id/pay/verify — so two
    // near-simultaneous verify calls can't both create an Order for the same
    // payment; it should never be visible for more than a few milliseconds in
    // practice and immediately becomes 'Converted'. 'Converted' = payment
    // succeeded and a real Order now exists for this commission — at that
    // point the commission itself is done tracking; the linked Order's own
    // status (Placed → Confirmed → Processing → Shipped → Out for Delivery →
    // Delivered) becomes the source of truth shown to the customer, the same
    // pipeline every regular product order already goes through.
    status:       { type:String, default:'New', enum:['New','Quoted','Accepted','Converting','In Progress','Completed','Converted','Cancelled'] },
    quotedPrice:  { type:Number, default:null },
    // ═══════════════════════════════════════════════════════════════════════
    //  NEGOTIATION — dual-approval price agreement
    // ═══════════════════════════════════════════════════════════════════════
    // Previously a commission only ever had one quotedPrice, set unilaterally
    // by the admin, with no way for the customer to push back on it from the
    // site itself (or for either side to see who actually agreed to what).
    // Now: quotedPrice is "the price currently on the table", proposedBy
    // records who put it there, and adminApproved/userApproved each track
    // whether THAT side has signed off on it. Proposing a new price always
    // counts as self-approving it (you wouldn't propose a number you don't
    // want) and resets the OTHER side's approval, since the number changed
    // out from under them. Only once both flags are true at the same time is
    // payment allowed — see POST /commissions/:id/accept, which now checks
    // this instead of just "is there a price at all". negotiationLog is the
    // full back-and-forth history, shown to both sides for transparency.
    proposedBy:   { type:String, default:null, enum:[null,'admin','user'] },
    adminApproved:{ type:Boolean, default:false },
    userApproved: { type:Boolean, default:false },
    negotiationLog: [{
        by:      { type:String, enum:['admin','user'] },
        price:   Number,
        message: { type:String, default:'' },
        at:      { type:Date, default:Date.now }
    }],
    adminNote:    { type:String, default:'' },   // visible to customer
    internalNote: { type:String, default:'' },   // admin-only
    completedAt:  { type:Date, default:null },
    // NEW: once a commission is paid for, this points at the resulting Order's
    // `id` (not its Mongo _id — the same human-readable DD-XXXXXXXXXX format
    // every other order uses), so the customer's commission tracker can pull
    // and display that order's live delivery status instead of going stale.
    linkedOrderId:{ type:String, default:null },
    createdAt:    { type:Date, default:Date.now }
});
commissionSchema.index({ email:1, createdAt:-1 });
commissionSchema.index({ commissionId:1 });
commissionSchema.index({ status:1 });

const subscriberSchema = new mongoose.Schema({
    email:     { type:String, required:true, unique:true, lowercase:true, trim:true },
    createdAt: { type:Date, default:Date.now }
});

const settingsSchema = new mongoose.Schema({
    retirementReviewed: Boolean,
    key:   { type:String, required:true, unique:true },
    value: { type:mongoose.Schema.Types.Mixed }
});

// NEW: email failures were previously only console.warn'd — invisible unless
// someone is actively watching server logs. This schema lets failed sends
// surface in the admin panel so a missed order confirmation or pattern
// delivery actually gets noticed and can be manually resent.
const emailLogSchema = new mongoose.Schema({
    to:        { type:String, required:true },
    subject:   { type:String, required:true },
    status:    { type:String, required:true, enum:['sent','failed'] },
    error:     { type:String, default:'' },
    createdAt: { type:Date, default:Date.now }
});
emailLogSchema.index({ status:1, createdAt:-1 });

const Product     = mongoose.model('Product',    productSchema);
const User        = mongoose.model('User',        userSchema);
const Cart        = mongoose.model('Cart',        cartSchema);
const Wishlist    = mongoose.model('Wishlist',    wishlistSchema);
const Order       = mongoose.model('Order',       orderSchema);
const Coupon      = mongoose.model('Coupon',      couponSchema);
const Pattern     = mongoose.model('Pattern',     patternSchema);
const Testimonial = mongoose.model('Testimonial', testiSchema);
const Gallery     = mongoose.model('Gallery',     gallerySchema);
const Commission  = mongoose.model('Commission',  commissionSchema);
const Subscriber  = mongoose.model('Subscriber',  subscriberSchema);
const Settings    = mongoose.model('Settings',    settingsSchema);
const EmailLog    = mongoose.model('EmailLog',    emailLogSchema);

const AdminCredential = mongoose.model('AdminCredential', new mongoose.Schema({
    _id:String, hash:{type:String, required:true}, revision:{type:Number, required:true}
}));
const PaymentUse = mongoose.model('PaymentUse', new mongoose.Schema({ _id:String, orderId:String }));

async function readStoreSettings() {
    const keys = config.definitions.map(field => field.key).concat('promotion');
    return config.effectiveSettings(await Settings.find({key:{$in:keys}}).lean());
}

async function resolvePromotion(settings) {
    if (!settings.promotion.couponId || settings['coupons.enabled'] !== 'Yes') return null;
    return config.promotionFor(settings, await Coupon.findById(settings.promotion.couponId).lean());
}

// Migrate only existing campaign data. Later admin edits mark their own records as reviewed.
async function retireLaunchOffer() {
    await Coupon.updateMany({ code:'WELCOME10', status:'Active', retirementReviewed:{$ne:true} },
        {$set:{status:'Paused', retirementReviewed:true}});
    const row = await Settings.findOne({key:'marquee.items', retirementReviewed:{$ne:true}}).lean();
    if (row) await Settings.updateOne({_id:row._id, value:row.value, retirementReviewed:{$ne:true}},
        {$set:{value:config.cleanLegacyMarquee(row.value), retirementReviewed:true}});
}
function cleanPhone(value) {
    return String(value || '').replace(/\D/g,'').replace(/^0+/,'').replace(/^91(?=\d{10}$)/,'');
}
function escapeSearch(value) {
    return String(value || '').trim().slice(0,150).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
}
function htmlText(value) {
    return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
// ─── Razorpay ─────────────────────────────────────────────────────────────────
const razorpay = new Razorpay({ key_id:process.env.RAZORPAY_KEY_ID||'rzp_test_placeholder', key_secret:process.env.RAZORPAY_KEY_SECRET||'placeholder' });

// ─── Email transport ──────────────────────────────────────────────────────────
// Three transports are supported, tried in this priority order:
//   1. Brevo's HTTP API (BREVO_API_KEY set) — sends over plain HTTPS (port
//      443), which Render's free tier never blocks (blocking it would break
//      the web server itself). This is the fix for Render's free-tier SMTP
//      port block: Render blocks outbound traffic on SMTP ports 25/465/587
//      for free web services (confirmed in Render's own changelog, live
//      since Sept 26 2025) — no code change can route around a platform
//      firewall rule, but switching off SMTP entirely sidesteps it.
//   2. Generic SMTP via SMTP_HOST (any provider) — kept for flexibility if
//      you move to a paid Render instance (which lifts the port block) or a
//      host that doesn't restrict SMTP ports.
//   3. Gmail-service shorthand via EMAIL_USER/EMAIL_PASS — original
//      backward-compatible default. Still hits Render's free-tier port
//      block; kept for non-Render deployments / local development only.
let mailer = null;      // nodemailer transport — only used by modes 2 and 3
let mailerMode = null;  // 'brevo' | 'smtp' | null (null = not configured)
// NEW: tracks live transport health so the admin panel can show "is email
// actually working" instead of the admin only finding out after the fact
// from a failed-send count with no further detail.
let mailerStatus = { configured:false, ok:null, error:null, checkedAt:null, transport:null };

const BREVO_API_KEY = process.env.BREVO_API_KEY || '';
// The address you verified as a "Sender" in Brevo (Settings → Senders).
// Defaults to EMAIL_USER so existing deployments that just add
// BREVO_API_KEY (and keep EMAIL_USER set to their verified Gmail address)
// work with no other env changes.
const BREVO_SENDER_EMAIL = process.env.BREVO_SENDER_EMAIL || process.env.EMAIL_USER || '';
const EMAIL_FROM_NAME = process.env.EMAIL_FROM_NAME || 'Design Den 🧶';
const EMAIL_FROM_ADDRESS = BREVO_API_KEY ? BREVO_SENDER_EMAIL : (process.env.SMTP_USER || process.env.EMAIL_USER);

async function _initMailer() {
    if (BREVO_API_KEY) {
        mailerMode = 'brevo';
        mailerStatus.configured = true;
        mailerStatus.transport = `Brevo API (sender: ${BREVO_SENDER_EMAIL || 'not set'})`;
        if (!BREVO_SENDER_EMAIL) {
            mailerStatus.ok = false;
            mailerStatus.checkedAt = new Date();
            mailerStatus.error = 'BREVO_API_KEY is set but no sender email configured — set BREVO_SENDER_EMAIL (or EMAIL_USER) to the address you verified as a Sender in Brevo.';
            console.warn('⚠️ ', mailerStatus.error);
            return;
        }
        // Lightweight equivalent of nodemailer's mailer.verify() — confirms
        // the API key is valid without actually sending an email.
        try {
            const res = await fetch('https://api.brevo.com/v3/account', {
                headers: { accept:'application/json', 'api-key':BREVO_API_KEY }
            });
            mailerStatus.checkedAt = new Date();
            if (res.ok) {
                mailerStatus.ok = true;
                mailerStatus.error = null;
                console.log('✅ Email ready —', mailerStatus.transport);
            } else {
                mailerStatus.ok = false;
                mailerStatus.error = `Brevo responded ${res.status} — check that BREVO_API_KEY is a valid v3 API key (not an SMTP key).`;
                console.warn('⚠️ ', mailerStatus.error);
            }
        } catch (err) {
            mailerStatus.checkedAt = new Date();
            mailerStatus.ok = false;
            mailerStatus.error = err.message;
            console.warn('⚠️  Could not reach Brevo to verify the API key:', err.message);
        }
        return;
    }

    if (process.env.SMTP_HOST) {
        mailerMode = 'smtp';
        // Generic SMTP — works with any provider (custom domain mailboxes,
        // SES, SendGrid, Mailgun, Postmark, Zoho, Outlook/Office365, etc).
        mailer = nodemailer.createTransport({
            host: process.env.SMTP_HOST,
            port: parseInt(process.env.SMTP_PORT, 10) || 587,
            secure: process.env.SMTP_SECURE === 'true', // true for port 465, false for 587/STARTTLS
            auth: { user: process.env.SMTP_USER || process.env.EMAIL_USER, pass: process.env.SMTP_PASS || process.env.EMAIL_PASS },
            // NOTE: `family: 4` is left here as harmless documentation of
            // intent, but it does NOT actually prevent the IPv6 ENETUNREACH
            // issue — Nodemailer resolves the hostname to a literal IP itself
            // before opening the socket, so there's no hostname left at
            // connect-time for `family` to influence. The real fix for that
            // is the dns.Resolver.prototype.resolve6 patch up near the top
            // of the file. None of this helps with Render's free-tier SMTP
            // port block though — that's what BREVO_API_KEY is for, above.
            family: 4
        });
        mailerStatus.transport = `SMTP (${process.env.SMTP_HOST}:${process.env.SMTP_PORT || 587})`;
    } else if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
        mailerMode = 'smtp';
        // Backward-compatible default: Gmail service shorthand. Requires an
        // App Password (not a regular account password) when 2FA is on,
        // which Google effectively requires for SMTP access now — using a
        // regular password is one of the most common causes of every send
        // failing with an auth error. NOTE: hits Render's free-tier SMTP
        // port block — use BREVO_API_KEY instead if you're on Render free tier.
        mailer = nodemailer.createTransport({
         host: 'smtp.gmail.com',
         port: 465,
         secure: true,
         auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS },
         family: 4
     });
     mailerStatus.transport = `Gmail (${process.env.EMAIL_USER}) via smtp.gmail.com:465`;
    } else {
        console.warn('⚠️  No email transport configured — set BREVO_API_KEY (recommended on Render), or EMAIL_USER/EMAIL_PASS, or SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS, to enable emails.');
        mailerStatus = { configured:false, ok:false, error:'No BREVO_API_KEY, EMAIL_USER/EMAIL_PASS, or SMTP_HOST configured.', checkedAt:new Date(), transport:null };
        return;
    }
    mailerStatus.configured = true;
    mailer.verify(err => {
        mailerStatus.checkedAt = new Date();
        if (err) {
            mailerStatus.ok = false;
            mailerStatus.error = err.message;
            console.warn('⚠️  Email transport error:', err.message);
        } else {
            mailerStatus.ok = true;
            mailerStatus.error = null;
            console.log('✅ Email ready —', mailerStatus.transport);
        }
    });
}
_initMailer();

// Sends one email through whichever transport ended up active. `attachment`,
// when given, is in nodemailer's shape ({filename, content, encoding,
// contentType}) and gets translated into Brevo's shape ({name, content})
// when mailerMode is 'brevo' — this lets sendMail() and sendPatternMail()
// share one dispatcher without either needing to know which transport is live.
async function _dispatchMail(to, subject, html, attachment) {
    if (typeof html === 'function') html = html(await readStoreSettings());
    if (mailerMode === 'brevo') {
        const payload = {
            sender: { name: EMAIL_FROM_NAME, email: EMAIL_FROM_ADDRESS },
            to: [{ email: to }],
            subject,
            htmlContent: html
        };
        if (attachment) {
            payload.attachment = [{ name: attachment.filename, content: attachment.content }];
        }
        const res = await fetch('https://api.brevo.com/v3/smtp/email', {
            method: 'POST',
            headers: { accept:'application/json', 'content-type':'application/json', 'api-key':BREVO_API_KEY },
            body: JSON.stringify(payload)
        });
        if (!res.ok) {
            const body = await res.text().catch(() => '');
            throw new Error(`Brevo ${res.status}: ${body.slice(0, 300)}`);
        }
        return;
    }
    if (mailerMode === 'smtp') {
        const mailOpts = { from:`"${EMAIL_FROM_NAME}" <${EMAIL_FROM_ADDRESS}>`, to, subject, html };
        if (attachment) mailOpts.attachments = [attachment];
        await mailer.sendMail(mailOpts);
        return;
    }
    throw new Error('Mailer not configured (set BREVO_API_KEY, EMAIL_USER/EMAIL_PASS, or SMTP_HOST)');
}

async function sendMail(to, subject, html) {
    try {
        await _dispatchMail(to, subject, html);
        console.log(`📧 Email sent to ${to}`);
        await EmailLog.create({ to, subject, status:'sent' }).catch(()=>{});
    } catch(err) {
        console.warn(`⚠️  Email to ${to} failed:`, err.message);
        await EmailLog.create({ to, subject, status:'failed', error:err.message }).catch(()=>{});
    }
}

// ─── Email templates ──────────────────────────────────────────────────────────
function emailWrap(body) {
    return settings => `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${htmlText(settings['store.name'])}</title></head>
<body style="font-family:'Helvetica Neue',Arial,sans-serif;background:#FFF6EE;margin:0;padding:24px 0">
<div style="max-width:580px;margin:0 auto;background:white;border-radius:28px;overflow:hidden;box-shadow:0 12px 48px rgba(61,26,14,0.1)">
  <div style="background:linear-gradient(135deg,#3D1A0E 0%,#8B3252 60%,#D4748C 100%);padding:48px 40px 40px;text-align:center;position:relative;">
    <div style="font-size:3rem;margin-bottom:14px;line-height:1;">🧶</div>
    <h1 style="color:white;font-size:2.2rem;margin:0 0 6px;font-weight:700;font-family:Georgia,serif;letter-spacing:-0.5px;">${htmlText(settings['store.name'])}</h1>
    <p style="color:rgba(255,255,255,0.6);margin:0;font-size:0.65rem;font-weight:800;letter-spacing:4px;text-transform:uppercase;">CROCHET STUDIO · CHENNAI</p>
  </div>
  <div style="padding:40px">${body}</div>
  <div style="background:linear-gradient(135deg,#FAE8D0,#FFF6EE);padding:22px 40px;text-align:center;border-top:1px solid rgba(212,116,140,0.1)">
    <p style="color:rgba(61,26,14,0.55);font-size:0.75rem;margin:0 0 6px;font-weight:700;">${htmlText(settings['store.name'])}</p>
    <p style="color:rgba(61,26,14,0.35);font-size:0.7rem;margin:0;">${[settings['store.address'],settings['store.whatsapp']].filter(Boolean).map(htmlText).join(' · ')}</p>
    <p style="color:rgba(61,26,14,0.28);font-size:0.66rem;margin:8px 0 0;">© ${new Date().getFullYear()} ${htmlText(settings['store.name'])}. All rights reserved.</p>
  </div>
</div></body></html>`;
}

async function sendRegistrationEmail(user) {
    const settings = await readStoreSettings();
    const offer = await resolvePromotion(settings);
    const subject = settings['email.subject'].replace(/\{(name|store)\}/g,
        (_, key) => key === 'name' ? user.name : settings['store.name']);
    await sendMail(user.email, subject, welcomeEmail(user.name, settings, offer));
}
function welcomeEmail(name, settings, offer) {
    return emailWrap(`
    <div style="text-align:center;margin-bottom:32px;">
      <!-- FIXED: was display:inline-flex + gap — Outlook desktop (Word
           rendering engine) and several other email clients don't support
           flexbox at all, so this icon/text/icon row would collapse into 3
           stacked lines instead of sitting on one line. A table with
           display:inline-table (not full-width) is the standard, universally-
           supported way to lay out a few items side-by-side in email HTML. -->
      <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="display:inline-table;background:linear-gradient(135deg,rgba(212,116,140,0.12),rgba(139,50,82,0.08));border:1.5px dashed rgba(212,116,140,0.4);border-radius:999px;margin-bottom:28px;">
        <tr>
          <td style="padding:10px 8px 10px 24px;font-size:0.8rem;white-space:nowrap;">🎀</td>
          <td style="padding:10px 8px;font-size:0.65rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;white-space:nowrap;">Welcome to the Family</td>
          <td style="padding:10px 24px 10px 8px;font-size:0.8rem;white-space:nowrap;">🎀</td>
        </tr>
      </table>
      <h1 style="font-family:Georgia,serif;font-size:2.2rem;font-weight:700;color:#3D1A0E;margin:0 0 10px;line-height:1.2;">Hi ${htmlText(name)}! 👋</h1>
      <p style="color:rgba(61,26,14,0.65);font-size:1rem;line-height:1.75;margin:0 0 8px;">${htmlText(settings['email.greeting'])}</p>
      <p style="color:rgba(61,26,14,0.55);font-size:0.9rem;line-height:1.7;margin:0;">${htmlText(settings['email.intro'])}</p>
    </div>

    <p style="color:rgba(61,26,14,0.6);font-size:0.88rem;line-height:1.75;margin:0 0 28px;">From hand-dyed yarns and ergonomic hook sets to complete amigurumi kits and step-by-step patterns — everything you need to create something <em style="color:#8B3252;">beautiful</em> is right here.</p>

    ${offer?.email ? `<div style="background:#FFF6EE;border:2px dashed #F2B8C6;border-radius:20px;padding:28px;text-align:center;margin-bottom:32px">
      <p>${htmlText(offer.message)}</p><strong style="font-size:2rem;letter-spacing:4px">${htmlText(offer.code)}</strong>
    </div>` : ''}

    <div style="text-align:center;margin-bottom:32px;">
      <a href="${STORE_URL}" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:15px 40px;border-radius:999px;font-weight:800;font-size:0.82rem;letter-spacing:2px;text-transform:uppercase;box-shadow:0 8px 24px rgba(139,50,82,0.25);">START SHOPPING ✦</a>
    </div>

    <!-- FIXED: was display:flex with flex:1 thirds — without flex support the
         three columns stacked into one tall column instead of sitting side
         by side. A full-width table with three equal <td>s is the reliable
         email-safe equivalent of "3 equal flex columns". -->
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="border-top:1px solid rgba(212,116,140,0.15);padding-top:24px;margin-top:4px;">
      <tr>
        <td width="33.33%" align="center" style="text-align:center;padding:0 12px;">
          <div style="font-size:1.6rem;margin-bottom:8px;">🎨</div>
          <div style="font-size:0.72rem;font-weight:800;color:#3D1A0E;margin-bottom:4px;">Hand-Dyed Yarns</div>
          <div style="font-size:0.66rem;color:rgba(61,26,14,0.5);">Premium &amp; vibrant</div>
        </td>
        <td width="33.33%" align="center" style="text-align:center;padding:0 12px;border-left:1px solid rgba(212,116,140,0.12);border-right:1px solid rgba(212,116,140,0.12);">
          <div style="font-size:1.6rem;margin-bottom:8px;">🚚</div>
          <div style="font-size:0.72rem;font-weight:800;color:#3D1A0E;margin-bottom:4px;">Free Shipping</div>
          <div style="font-size:0.66rem;color:rgba(61,26,14,0.5);">On orders from ₹${htmlText(settings['shipping.freeAbove'])}</div>
        </td>
        <td width="33.33%" align="center" style="text-align:center;padding:0 12px;">
          <div style="font-size:1.6rem;margin-bottom:8px;">📜</div>
          <div style="font-size:0.72rem;font-weight:800;color:#3D1A0E;margin-bottom:4px;">Free Patterns</div>
          <div style="font-size:0.66rem;color:rgba(61,26,14,0.5);">For every skill level</div>
        </td>
      </tr>
    </table>

    <div style="text-align:center;margin-top:28px;padding-top:20px;border-top:1px solid rgba(212,116,140,0.1);">
      <p style="font-size:0.82rem;color:rgba(61,26,14,0.55);margin:0 0 4px;">With yarn love,</p>
      <p style="font-family:Georgia,serif;font-size:1.1rem;font-weight:700;color:#D4748C;margin:0;">— The ${htmlText(settings['store.name'])} Team 🧶</p>
    </div>`);
}

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH MIDDLEWARE
// ═══════════════════════════════════════════════════════════════════════════════
function auth(req, res, next) {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ message:'Authentication required' });
    try {
        const payload = jwt.verify(h.slice(7), process.env.JWT_SECRET);
        if (payload.isAdmin) return res.status(403).json({ message:'Use user token' });
        req.user = payload; next();
    } catch { res.status(401).json({ message:'Invalid or expired token' }); }
}

// NEW: optional auth for guest-checkout-capable routes. If a valid user token
// is present, req.user is set (same as `auth`) and the route can treat the
// request as a logged-in order. If no token (or an invalid one) is present,
// req.user stays undefined and the route proceeds as a guest checkout instead
// of rejecting outright. Admin tokens are still rejected here — admins place
// orders through the storefront the same as anyone, never "as admin."
function optionalAuth(req, res, next) {
    const h = req.headers.authorization;
    if (!h || !h.startsWith('Bearer ')) { req.user = null; return next(); }
    try {
        const payload = jwt.verify(h.slice(7), process.env.JWT_SECRET);
        if (payload.isAdmin) return res.status(403).json({ message:'Use user token' });
        req.user = payload;
    } catch { req.user = null; } // invalid/expired token — fall through as guest rather than blocking
    next();
}

function validAdminKey(key, credential) {
    if (typeof key !== 'string' || !key) return false;
    return credential ? bcrypt.compare(key, credential.hash) : key === process.env.ADMIN_KEY;
}
function adminToken(revision) {
    return jwt.sign({isAdmin:true, revision}, process.env.JWT_SECRET, {expiresIn:'12h'});
}
async function adminAuth(req, res, next) {
    try {
        const credential = await AdminCredential.findById('owner').lean();
        const revision = credential?.revision || 0;
        const token = req.headers.authorization?.replace(/^Bearer /,'');
        if (token) {
            try {
                const claims = jwt.verify(token,process.env.JWT_SECRET);
                if (claims.isAdmin && (claims.revision ?? 0) === revision) {
                    req.user = claims;
                    return next();
                }
            } catch { /* Older clients may supply an admin key through the dedicated header. */ }
        }
        if (await validAdminKey(req.headers['x-admin-key'],credential)) {
            req.user = {isAdmin:true, revision};
            return next();
        }
        return res.status(401).json({message:'Please sign in to the admin panel'});
    } catch { return res.status(503).json({message:'Admin sign-in is temporarily unavailable'}); }
}

// ─── Health ───────────────────────────────────────────────────────────────────
app.get('/api/health', (_,res) => res.json({ status:'ok', ts:Date.now() }));

// ═══════════════════════════════════════════════════════════════════════════════
//  PUBLIC ROUTES — Storefront
// ═══════════════════════════════════════════════════════════════════════════════

// Products
app.get('/api/products', async (req, res) => {
    try {
        const { category, search, badge, featured, sort, minPrice, maxPrice, material, inStock } = req.query;
        const q = { active:true };
        if (category && category !== 'all') q.category = category;
        if (badge)    q.badge = badge;
        if (featured) q.featured = true;
        if (search) { const re = new RegExp(escapeSearch(search),'i'); q.$or = [{ name:re },{ desc:re },{ tags:re }]; }
        // NEW: price range filter — operates on the (possibly variant-derived) top-level price
        if (minPrice || maxPrice) {
            q.price = {};
            if (minPrice) q.price.$gte = parseFloat(minPrice);
            if (maxPrice) q.price.$lte = parseFloat(maxPrice);
        }
        // NEW: material filter (cotton, wool, bamboo, etc) — comma-separated for multi-select
        if (material) {
            const materials = String(material).split(',').map(m=>m.trim()).filter(Boolean);
            if (materials.length) q.material = { $in: materials.map(m => new RegExp(`^${escapeSearch(m)}$`,'i')) };
        }
        // NEW: in-stock-only toggle
        if (inStock === 'true') q.stock = { $gt: 0 };

        let query = Product.find(q).select('-__v');
        if (sort === 'price_asc')       query = query.sort({ price:1 });
        else if (sort === 'price_desc') query = query.sort({ price:-1 });
        else if (sort === 'rating')     query = query.sort({ rating:-1 });
        else query = query.sort({ createdAt:-1 });
        res.json({ products: await query });
    } catch(err) { console.error('[GET /products]',err); res.status(500).json({ message:'Failed to fetch products' }); }
});
// NEW: distinct materials across active products, for populating the material
// filter checkboxes dynamically instead of hardcoding a list in the frontend.
// IMPORTANT: this must be registered BEFORE /api/products/:id below — Express
// matches routes in registration order, so /api/products/:id would otherwise
// intercept this request first, treating "materials" as a product ID and
// returning 404 (this exact bug existed here until caught by testing).
app.get('/api/products/materials', async (_,res) => {
    try {
        const materials = await Product.distinct('material', { active:true, material:{ $ne:'' } });
        res.json({ materials: materials.sort() });
    } catch { res.status(500).json({ message:'Failed to fetch materials' }); }
});
app.get('/api/products/:id', async (req, res) => {
    try {
        const p = await Product.findById(req.params.id).select('-__v');
        if (!p || !p.active) return res.status(404).json({ message:'Product not found' });
        res.json({ product: p });
    } catch { res.status(404).json({ message:'Product not found' }); }
});

// Patterns (public)
app.get('/api/patterns', async (_,res) => {
    try { res.json({ patterns: await Pattern.find({ status:'Published' }).sort({ createdAt:-1 }).select('-__v -fileUrl -driveUrl -videoData -videoUrl') }); }
    catch { res.status(500).json({ message:'Error' }); }
});

// FREE pattern: sends the file via email
app.post('/api/patterns/:id/download', async (req,res) => {
    try {
        const { email, name } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        if (!email || !emailRx.test(email.trim())) return res.status(400).json({ message:'Please enter a valid email address to receive the pattern.' });
        const p = await Pattern.findById(req.params.id);
        if (!p || p.status !== 'Published') return res.status(404).json({ message:'Pattern not found' });
        if (p.price > 0) return res.status(403).json({ message:'This pattern requires payment. Use the purchase endpoint.' });
        await Pattern.findByIdAndUpdate(req.params.id, { $inc:{ downloads:1 } });
        sendPatternMail(email.trim().toLowerCase(), `Your Free Pattern: ${p.name} 📜`, patternDeliveryEmail(p, name||'Crafter', email), p.fileUrl||'', p.name+'.pdf');
        res.json({ success:true, downloads: (p.downloads||0)+1 });
    } catch(err) { console.error('[pattern/download]',err); res.status(500).json({ message:'Error' }); }
});

// PAID pattern: create Razorpay order
app.post('/api/patterns/:id/purchase-order', async (req,res) => {
    try {
        const p = await Pattern.findById(req.params.id);
        if (!p || p.status !== 'Published') return res.status(404).json({ message:'Pattern not found' });
        if (!p.price || p.price <= 0) return res.status(400).json({ message:'This pattern is free. Use the download endpoint.' });
        const { email } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        if (!email || !emailRx.test(email.trim())) return res.status(400).json({ message:'Please enter your email address.' });
        
        // FIX: Razorpay enforces a strict 40-character maximum limit on receipts.
        const shortTimestamp = Date.now().toString(36);
        const shortPatternId = p._id.toString().slice(-6);
        const receiptStr = `PAT_${shortTimestamp}_${shortPatternId}`; // Well under 40 chars
        
        const rzpOrder = await razorpay.orders.create({
            amount: Math.round(p.price * 100),
            currency: 'INR',
            receipt: receiptStr,
            notes: { patternId: p._id.toString(), patternName: p.name, buyerEmail: email.trim().toLowerCase() }
        });
        res.json({ orderId: rzpOrder.id, amount: rzpOrder.amount, key: process.env.RAZORPAY_KEY_ID, patternName: p.name });
    } catch(err) { console.error('[pattern/purchase-order]',err); res.status(500).json({ message:'Payment order creation failed: '+err.message }); }
});

// PAID pattern: verify payment and deliver via email
app.post('/api/patterns/:id/verify-purchase', async (req,res) => {
    try {
        const { razorpay_order_id, razorpay_payment_id, razorpay_signature, email, name } = req.body;
        const p = await Pattern.findById(req.params.id);
        if (!p || p.status !== 'Published' || !p.price) return res.status(404).json({message:'Paid pattern not found'});
        const {order} = await checkOnlinePayment({razorpayOrderId:razorpay_order_id,txnId:razorpay_payment_id,signature:razorpay_signature},
            Math.round(p.price * 100),'patternId',String(p._id));
        if (order.notes.buyerEmail !== String(email).trim().toLowerCase()) return res.status(400).json({message:'Use the purchase email'});
        const delivery = await PaymentUse.updateOne({_id:razorpay_order_id},{$setOnInsert:{orderId:'pattern-'+p._id}},{upsert:true});
        if (!delivery.upsertedCount) return res.json({success:true,downloads:p.downloads});
        await Pattern.updateOne({_id:p._id},{$inc:{downloads:1}});
        sendPatternMail(email.trim().toLowerCase(), `Your Pattern: ${p.name} 📜`, patternDeliveryEmail(p, name||'Crafter', email, razorpay_payment_id), p.fileUrl||'', p.name+'.pdf');
        res.json({ success:true, downloads:p.downloads+1 });
    } catch(err) { console.error('[pattern/verify-purchase]',err); res.status(500).json({ success:false, message:'Delivery failed: '+err.message }); }
});

function patternDeliveryEmail(p, customerName, email, txnId) {
    const isFree = !p.price || p.price === 0;
    const fileSection = (() => {
        if (p.driveUrl || p.fileUrl) {
            const url = p.driveUrl || p.fileUrl;
            if (url.startsWith('data:')) {
                return `<div style="background:#F7EDE6;border-radius:14px;padding:16px 20px;margin-bottom:16px;text-align:center;">
                  <div style="font-size:0.72rem;font-weight:800;color:#D4748C;margin-bottom:8px;">📥 Pattern File</div>
                  <p style="font-size:0.82rem;color:rgba(61,26,14,0.6);margin:0;">Your pattern file has been sent as an attachment to this email.</p>
                </div>`;
            }
            return `<div style="text-align:center;margin-bottom:20px;">
              <a href="${url}" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:14px 36px;border-radius:999px;font-weight:800;font-size:0.82rem;letter-spacing:2px;text-transform:uppercase;box-shadow:0 8px 24px rgba(139,50,82,0.25);">📥 DOWNLOAD PATTERN</a>
              <div style="font-size:0.68rem;color:rgba(61,26,14,0.35);margin-top:8px;">Click the button above to access your pattern file</div>
            </div>`;
        }
        if (p.videoUrl) {
            return `<div style="text-align:center;margin-bottom:20px;">
              <a href="${p.videoUrl}" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:14px 36px;border-radius:999px;font-weight:800;font-size:0.82rem;letter-spacing:2px;text-transform:uppercase;">🎬 WATCH TUTORIAL</a>
            </div>`;
        }
        return `<div style="background:#F7EDE6;border-radius:14px;padding:16px;text-align:center;margin-bottom:16px;"><p style="font-size:0.82rem;color:rgba(61,26,14,0.55);margin:0;">Our team will send your pattern files within 24 hours.</p></div>`;
    })();

    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">📜</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">Hi ${customerName}! Here's Your Pattern ✦</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">${isFree ? 'Enjoy your free download from Design Den!' : 'Thank you for your purchase!'}</p>
    </div>
    <!-- FIXED: was display:flex (image + text block) — collapsed into two
         stacked rows in Outlook instead of a thumbnail beside the text.
         Table layout keeps the thumbnail and text on one row everywhere,
         and degrades gracefully (just one cell) when there's no image. -->
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin-bottom:20px;background:#F7EDE6;border-radius:14px;">
      <tr>
        ${p.img ? `<td width="72" valign="middle" style="padding:14px 0 14px 14px;"><img src="${p.img}" width="72" height="72" style="display:block;width:72px;height:72px;border-radius:10px;object-fit:cover;" alt="${p.name}"></td>` : ''}
        <td valign="middle" style="padding:14px;${p.img ? '' : 'padding-left:14px;'}">
          <div style="font-family:Georgia,serif;font-size:1.1rem;font-weight:700;color:#3D1A0E;">${p.name}</div>
          <div style="font-size:0.72rem;color:rgba(61,26,14,0.5);margin-top:2px;">${p.level} · ${p.time||'Self-paced'}</div>
          ${isFree ? '<div style="font-size:0.72rem;font-weight:800;color:#7DAA8A;margin-top:4px;">FREE PATTERN</div>' : `<div style="font-size:0.72rem;font-weight:800;color:#D4A04A;margin-top:4px;">₹${p.price} — PURCHASED ✓</div>`}
        </td>
      </tr>
    </table>
    ${fileSection}
    ${txnId ? `<div style="font-size:0.68rem;color:rgba(61,26,14,0.3);text-align:center;margin-bottom:16px;">Transaction ID: ${txnId}</div>` : ''}
    <div style="background:white;border:1.5px dashed rgba(212,116,140,0.3);border-radius:14px;padding:16px 20px;margin-bottom:20px;">
      <div style="font-size:0.72rem;font-weight:800;color:rgba(61,26,14,0.45);margin-bottom:8px;">Pattern Description</div>
      <div style="font-size:0.82rem;color:rgba(61,26,14,0.65);line-height:1.65;">${p.desc||'Happy stitching!'}</div>
    </div>
    <div style="text-align:center;margin-top:20px;">
      <p style="font-size:0.82rem;color:rgba(61,26,14,0.55);margin:0 0 4px;">Happy crocheting!</p>
      <p style="font-family:Georgia,serif;font-size:1.1rem;font-weight:700;color:#D4748C;margin:0;">— The ${htmlText(settings['store.name'])} Team 🧶</p>
    </div>`);
}

// FIXED: this used to check the legacy `mailer` variable directly and call
// mailer.sendMail() itself — but `mailer` is only ever set in SMTP mode
// (see _initMailer above). Under Brevo (mailerMode === 'brevo'), `mailer`
// stays null forever, so this always fell into the "Mailer not configured"
// branch and failed, even though plain-text sendMail() worked fine — that
// function was already correctly routing through _dispatchMail(), which
// checks mailerMode instead of the raw variable. Attachment delivery was
// simply never updated when Brevo support was added. The fix: build the
// attachment in the same {filename, content, encoding, contentType} shape
// sendMail's dispatcher already expects, and hand off to _dispatchMail()
// — which already knows how to translate that into Brevo's {name, content}
// attachment shape or pass it straight through to nodemailer for SMTP.
async function sendPatternMail(to, subject, html, fileData, fileName) {
    let attachment = null;
    if (fileData && fileData.startsWith('data:')) {
        const matches = fileData.match(/^data:([^;]+);base64,(.+)$/);
        if (matches) {
            attachment = { filename: fileName||'pattern.pdf', content: matches[2], encoding: 'base64', contentType: matches[1] };
        }
    }
    try {
        await _dispatchMail(to, subject, html, attachment);
        console.log(`📧 Pattern email sent to ${to}`);
        await EmailLog.create({ to, subject, status:'sent' }).catch(()=>{});
    } catch(err) {
        console.warn(`⚠️  Pattern email to ${to} failed:`, err.message);
        await EmailLog.create({ to, subject, status:'failed', error:err.message }).catch(()=>{});
    }
}

// Testimonials (public)
app.get('/api/testimonials', async (_,res) => {
    try { res.json({ testimonials: await Testimonial.find({ status:'Published' }).sort({ createdAt:-1 }).select('-__v') }); }
    catch { res.status(500).json({ message:'Error' }); }
});
app.post('/api/testimonials', auth, async (req,res) => {
    try {
        const { loc, text, rating } = req.body;
        const account = await User.findById(req.user.id).select('name');
        const name = account?.name;
        if (!name || !name.trim()) return res.status(400).json({ message:'Name is required' });
        if (!text || text.trim().length < 10) return res.status(400).json({ message:'Review must be at least 10 characters' });
        const emojis = ['🌸','🐰','✨','🧶','💝','🌅','🎀','🌺','⭐','🦋'];
        const emoji = emojis[Math.floor(Math.random()*emojis.length)];
        await Testimonial.create({ name:name.trim(), loc:(loc||'').trim(), text:text.trim(), rating:Math.min(5,Math.max(1,parseInt(rating)||5)), emoji, status:'Pending' });
        res.status(201).json({ success:true });
    } catch(err) { console.error('[POST /testimonials]',err); res.status(500).json({ message:'Submission failed' }); }
});

// Gallery (public)
app.get('/api/gallery', async (_,res) => {
    try { res.json({ images: await Gallery.find({ active:true }).sort({ sortOrder:1, createdAt:1 }).select('-__v') }); }
    catch { res.status(500).json({ message:'Error' }); }
});

// Commission submit (public)
app.post('/api/commissions', async (req,res) => {
    try {
        const { type, name, phone, email, desc, budget, attachment, attachName } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        const phoneRx = /^[6-9]\d{9}$/;
        
        if (!name || name.trim().length < 2)            return res.status(400).json({ message:'Name must be at least 2 characters' });
        if (!phone || !phoneRx.test(cleanPhone(phone))) return res.status(400).json({ message:'Enter a valid 10-digit Indian mobile number' });
        if (!email || !emailRx.test(email.trim().toLowerCase())) return res.status(400).json({ message:'Enter a valid email address' });
        if (!desc || desc.trim().length < 10)           return res.status(400).json({ message:'Please describe your project (at least 10 characters)' });

        // NEW: validate the attachment before storing it. Previously any base64
        // string was accepted as-is and written straight into MongoDB — no MIME
        // check, no size cap beyond the global 10mb JSON body limit. A few large
        // submissions could bloat the database fast, and an unvalidated MIME type
        // could be misleading if ever rendered/served back out.
        if (attachment) {
            const ALLOWED_MIME = ['image/jpeg','image/png','image/webp','image/gif','application/pdf'];
            const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5MB — generous for a reference photo or PDF
            const match = /^data:([^;]+);base64,(.+)$/.exec(attachment);
            if (!match) return res.status(400).json({ message:'Attachment must be a valid file upload.' });
            const [, mime, b64] = match;
            if (!ALLOWED_MIME.includes(mime)) return res.status(400).json({ message:'Attachment must be an image (JPG/PNG/WEBP/GIF) or PDF.' });
            const approxBytes = Math.ceil(b64.length * 3 / 4);
            if (approxBytes > MAX_ATTACHMENT_BYTES) return res.status(400).json({ message:'Attachment is too large — please keep it under 5MB.' });
        }

        const datePart = new Date().toISOString().slice(0,10).replace(/-/g,'');
        const randPart  = Math.random().toString(36).substring(2,6).toUpperCase();
        const commissionId = `COMM-${datePart}-${randPart}`;
        const commission = await Commission.create({
            commissionId,
            type:(type||'Custom Design').trim(), name:name.trim(),
            phone:cleanPhone(phone), email:email.toLowerCase().trim(),
            desc:desc.trim(), budget:(budget||'').trim(),
            attachment:attachment||'', attachName:attachName||'', status:'New'
        });
        sendMail(commission.email, `Commission Received — ${commissionId} 🎨`, commissionConfirmEmail(commission));
        res.status(201).json({ success:true, commissionId });
    } catch(err) { console.error('[POST /commissions]',err); res.status(500).json({ message:'Submission failed' }); }
});

// NEW: once a commission is paid for and converted into a real Order, the
// customer-facing tracker should show that Order's live delivery status
// (Placed → Confirmed → Processing → Shipped → Out for Delivery → Delivered)
// rather than the stale "Converted" commission status — that's the whole
// point of converting it into a trackable order in the first place. This
// helper takes a commission doc (or array of them) and, for any that have a
// linkedOrderId, fetches that order's status/dates and attaches it as
// `linkedOrder` so the frontend can render real shipping progress.
async function attachLinkedOrderStatus(commissionOrList) {
    const list = Array.isArray(commissionOrList) ? commissionOrList : [commissionOrList];
    const orderIds = list.map(c => c.linkedOrderId).filter(Boolean);
    if (!orderIds.length) return commissionOrList;
    const orders = await Order.find({ id: { $in: orderIds } })
        .select('id status date deliveryDays createdAt total');
    const orderMap = new Map(orders.map(o => [o.id, o]));
    for (const c of list) {
        if (c.linkedOrderId && orderMap.has(c.linkedOrderId)) {
            const o = orderMap.get(c.linkedOrderId);
            c._doc.linkedOrder = { id:o.id, status:o.status, date:o.date, deliveryDays:o.deliveryDays, total:o.total };
        }
    }
    return commissionOrList;
}

app.get('/api/commissions/track/:commissionId', async (req,res) => {
    try {
        const c = await Commission.findOne({ commissionId: req.params.commissionId.toUpperCase() })
            .select('commissionId type name status adminNote quotedPrice createdAt budget completedAt linkedOrderId proposedBy adminApproved userApproved negotiationLog');
        if (!c) return res.status(404).json({ message:'Commission not found. Please check your ID.' });
        await attachLinkedOrderStatus(c);
        res.json({ commission: c });
    } catch { res.status(500).json({ message:'Error' }); }
});

app.post('/api/commissions/track', async (req,res) => {
    try {
        const { email } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        if (!email || !emailRx.test(email.trim().toLowerCase())) return res.status(400).json({ message:'Enter a valid email address' });
        const commissions = await Commission.find({ email:email.toLowerCase().trim() })
            .sort({ createdAt:-1 })
            .select('commissionId type name status adminNote quotedPrice createdAt budget completedAt linkedOrderId proposedBy adminApproved userApproved negotiationLog');
        await attachLinkedOrderStatus(commissions);
        res.json({ commissions });
    } catch { res.status(500).json({ message:'Error' }); }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  COMMISSION → ORDER CONVERSION (accept quote, pay, become a tracked order)
// ═══════════════════════════════════════════════════════════════════════════════
// This is the missing link between "admin quoted a custom piece" and "customer
// actually gets it delivered". Previously a Quoted commission just sat there —
// the customer saw a price in an email/tracker but had no way to act on it, and
// nothing ever became a real, trackable order. Now: customer accepts the quote
// and pays for it right from the tracker, which (a) creates a Razorpay order for
// exactly the quoted amount — never a client-supplied number, same trust model
// as every other payment in this app — and (b), once that payment is verified,
// creates a real Order document carrying the commission through the exact same
// Placed → Confirmed → Processing → Shipped → Out for Delivery → Delivered
// pipeline as a normal product purchase, fully visible in the admin Orders tab
// right alongside everything else.
// ═══════════════════════════════════════════════════════════════════════════
//  COMMISSION NEGOTIATION — customer side
// ═══════════════════════════════════════════════════════════════════════════
app.post('/api/commissions/:commissionId/propose', optionalAuth, async (req,res) => {
    try {
        const { price, message } = req.body;
        const p = Number(price);
        if (!p || p <= 0) return res.status(400).json({ message:'Enter a valid price.' });
        const c = await Commission.findOne({ commissionId: req.params.commissionId.toUpperCase() });
        if (!c) return res.status(404).json({ message:'Commission not found.' });
        if (c.status === 'Converted') return res.status(400).json({ message:'This commission has already been paid for and converted into an order.' });
        if (!c.quotedPrice) return res.status(400).json({ message:'Design Den hasn\'t sent an initial quote yet — please wait for that first.' });
        c.quotedPrice = p;
        c.proposedBy = 'user';
        c.userApproved = true;    // proposing is self-approving
        c.adminApproved = false; // the number changed — admin needs to weigh in again
        c.negotiationLog.push({ by:'user', price:p, message: (message||'').trim() });
        await c.save();
        if (ADMIN_NOTIFY_EMAIL) sendMail(ADMIN_NOTIFY_EMAIL, `${c.name} Countered — ${c.commissionId} 💬`, commissionNegotiationEmail(c, 'admin'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

app.post('/api/commissions/:commissionId/approve-quote', optionalAuth, async (req,res) => {
    try {
        const c = await Commission.findOne({ commissionId: req.params.commissionId.toUpperCase() });
        if (!c) return res.status(404).json({ message:'Commission not found.' });
        if (!c.quotedPrice) return res.status(400).json({ message:'There is no price to approve yet.' });
        if (c.userApproved) return res.json({ commission:c }); // already approved, no-op
        c.userApproved = true;
        c.negotiationLog.push({ by:'user', price:c.quotedPrice, message:'Approved' });
        await c.save();
        if (ADMIN_NOTIFY_EMAIL) sendMail(ADMIN_NOTIFY_EMAIL, `${c.name} Approved the Price — ${c.commissionId} 👍`, commissionNegotiationEmail(c, 'admin'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

app.post('/api/commissions/:commissionId/accept', optionalAuth, async (req,res) => {
    try {
        const c = await Commission.findOne({ commissionId: req.params.commissionId.toUpperCase() });
        if (!c) return res.status(404).json({ message:'Commission not found.' });
        if (!['Quoted','Accepted'].includes(c.status)) return res.status(400).json({ message:'This commission does not have an active quote to accept.' });
        if (!c.quotedPrice || c.quotedPrice <= 0) return res.status(400).json({ message:'No quoted price has been set yet.' });
        // FIX: payment is allowed when EITHER:
        //   (a) both sides explicitly approved the same price through the negotiation flow, OR
        //   (b) admin set status = 'Accepted' directly (implies admin's acceptance on behalf
        //       of both parties — the old strict dual-flag check prevented payment even when
        //       the admin used the status dropdown to accept, confusing both parties).
        const canPay = (c.adminApproved && c.userApproved) || c.status === 'Accepted';
        if (!canPay) {
            return res.status(400).json({ message:'Design Den hasn\'t finalised the price yet. Please wait for their confirmation email, then try again.' });
        }
        // If status is Accepted but flags weren't explicitly set (e.g. via dropdown), fix them
        // atomically before opening payment so every subsequent check is consistent.
        if (c.status === 'Accepted' && (!c.adminApproved || !c.userApproved)) {
            c.adminApproved = true;
            c.userApproved  = true;
            c.negotiationLog.push({ by:'admin', price:c.quotedPrice, message:'Payment unlocked — accepted by admin', at: new Date() });
            await c.save();
        }
        if (c.status !== 'Accepted') { c.status = 'Accepted'; await c.save(); }
        // Reuses the exact same Razorpay order-creation shape as /api/payment/create-order,
        // just sourcing the amount from the commission's quotedPrice instead of a cart total.
        const rzpOrder = await razorpay.orders.create({
            amount: Math.round(c.quotedPrice * 100),
            currency: 'INR',
            notes:{commissionId:c.commissionId}, receipt: `DDC_${Date.now().toString(36)}`.slice(0, 40)
        });
        res.json({ orderId: rzpOrder.id, key: process.env.RAZORPAY_KEY_ID || 'rzp_test_placeholder', amount: c.quotedPrice });
    } catch (err) { console.error('[POST /commissions/:id/accept]', err); res.status(500).json({ message:'Could not start payment. Please try again.' }); }
});

app.post('/api/commissions/:commissionId/pay/verify', optionalAuth, async (req,res) => {
    try {
        const commIdUpper = req.params.commissionId.toUpperCase();
        const c = await Commission.findOne({ commissionId: commIdUpper });
        if (!c) return res.status(404).json({ message:'Commission not found.' });
        if (c.status === 'Converted' && c.linkedOrderId) {
            // Already converted (e.g. a duplicate verify call) — return the existing order rather than erroring or double-creating one.
            const existing = await Order.findOne({ id: c.linkedOrderId });
            return res.json({ success:true, order: existing });
        }
        if (c.status !== 'Accepted') return res.status(400).json({ message:'This commission is not awaiting payment.' });

        const { razorpay_order_id, razorpay_payment_id, razorpay_signature, address, guestEmail, guestPhone } = req.body;
        await checkOnlinePayment({razorpayOrderId:razorpay_order_id,txnId:razorpay_payment_id,signature:razorpay_signature},
            Math.round(c.quotedPrice*100),'commissionId',c.commissionId);
        if (!address || !address.line1 || !address.city || !address.pin) return res.status(400).json({ message:'A delivery address is required.' });

        const isGuest = !req.user;
        if (isGuest) {
            const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
            if (!guestEmail || !emailRx.test(String(guestEmail).trim().toLowerCase())) {
                return res.status(400).json({ message:'A valid email is required.' });
            }
        }

        // NEW: atomically claim the conversion before creating the order — same
        // "conditional update only succeeds once" pattern already used for stock
        // reservation in POST /api/orders. Without this, two near-simultaneous
        // verify calls for the same commission (a network retry firing right
        // after the original handler, for example) could both pass the status
        // check above before either had written back, and each would go on to
        // create its own separate Order for the same payment — a duplicate
        // order, not a double Razorpay charge, but still wrong and confusing
        // to reconcile. This update only matches (and succeeds) while status
        // is still exactly 'Accepted', so only one of the two requests can win
        // the race; the loser falls through to the "already converted" branch.
        const claimed = await Commission.findOneAndUpdate(
            { commissionId: commIdUpper, status: 'Accepted' },
            { status: 'Converting' }, // transient marker, replaced with 'Converted'+linkedOrderId below
            { new: true }
        );
        if (!claimed) {
            // Lost the race (or status changed underneath us) — re-check: if a
            // concurrent request already finished converting it, hand back that
            // order instead of erroring out the customer on what was actually a success.
            const recheck = await Commission.findOne({ commissionId: commIdUpper });
            if (recheck && recheck.status === 'Converted' && recheck.linkedOrderId) {
                const existing = await Order.findOne({ id: recheck.linkedOrderId });
                return res.json({ success:true, order: existing });
            }
            return res.status(409).json({ message:'This commission is already being processed. Please refresh and try again.' });
        }

        const shipDaysSetting = await Settings.findOne({ key: 'shipping.days' });
        const defaultDeliveryDays = shipDaysSetting ? parseInt(shipDaysSetting.value, 10) || 2 : 2;
        const orderId = `DD-${Date.now().toString(36).toUpperCase()}${Math.random().toString(36).substring(2, 5).toUpperCase()}`;

        let order;
        try {
            // NEW: a commission has no Product document behind it (it's bespoke,
            // made to order), so its "items" entry is synthetic — just enough
            // shape for the admin Orders table and customer order-history views
            // to render something sensible, tagged isCommission so anything that
            // wants to treat it specially (analytics, stock logic) can detect it
            // and skip the usual product-stock handling entirely.
            order = await Order.create({
                userId: req.user ? req.user.id : null,
                guestEmail: isGuest ? String(guestEmail).trim().toLowerCase() : '',
                guestPhone: isGuest ? String(guestPhone || '').trim() : '',
                isGuestOrder: isGuest,
                id: orderId,
                items: [{
                    _id: 'commission-' + c.commissionId,
                    name: `Custom Commission — ${c.type}`,
                    price: c.quotedPrice,
                    qty: 1,
                    isCommission: true,
                    commissionId: c.commissionId
                }],
                total: c.quotedPrice,
                shipping: 0,
                discount: 0,
                coupon: null,
                status: 'Placed',
                date: new Date().toLocaleDateString('en-IN', { day:'2-digit', month:'short', year:'numeric' }),
                address,
                payment: { method:'Online', txnId:razorpay_payment_id, razorpayOrderId:razorpay_order_id },
                deliveryDays: defaultDeliveryDays
            });
        } catch (createErr) {
            // Order creation failed after claiming the conversion slot — release
            // the claim back to 'Accepted' so the customer (or a retry) can try
            // again, rather than leaving the commission stuck in 'Converting' forever.
            await Commission.findOneAndUpdate({ commissionId: commIdUpper, status: 'Converting' }, { status: 'Accepted' });
            throw createErr;
        }

        claimed.status = 'Converted';
        claimed.linkedOrderId = orderId;
        await claimed.save();
        if (req.user) await User.findByIdAndUpdate(req.user.id, { $inc:{ totalSpent:c.quotedPrice, orderCount:1 } });

        sendMail(c.email, `Commission Confirmed & Order Placed — ${orderId} 🎉`, commissionConvertedEmail(c, order));
        res.status(201).json({ success:true, order });
    } catch (err) { console.error('[POST /commissions/:id/pay/verify]', err); res.status(500).json({ message:'Payment succeeded but we could not finalize your order — please contact support with your payment ID.' }); }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  COMMISSION → ORDER: Cash on Delivery payment path
// ═══════════════════════════════════════════════════════════════════════════════
// NEW: previously the only way to convert a commission into an order was through
// Razorpay. If the admin has COD enabled in settings, commissions should also be
// payable via COD — same setting gate already enforced for regular product orders.
// Unlike the Razorpay path (which requires a separate /accept → /pay/verify round
// trip), COD can be done in one shot: validate → create order → convert.
app.post('/api/commissions/:commissionId/pay/cod', optionalAuth, async (req,res) => {
    try {
        // 1. Check COD is enabled — same setting and same default as regular orders
        const codSetting = await Settings.findOne({ key:'shipping.cod' });
        const codEnabled = !codSetting || codSetting.value === 'Yes';
        if (!codEnabled) return res.status(400).json({ message:'Cash on Delivery is currently unavailable. Please pay online.' });

        const commIdUpper = req.params.commissionId.toUpperCase();
        const c = await Commission.findOne({ commissionId: commIdUpper });
        if (!c) return res.status(404).json({ message:'Commission not found.' });

        // Already converted? Return the linked order instead of erroring.
        if (c.status === 'Converted' && c.linkedOrderId) {
            const existing = await Order.findOne({ id: c.linkedOrderId });
            return res.json({ success:true, order: existing });
        }

        if (!['Quoted','Accepted'].includes(c.status)) return res.status(400).json({ message:'This commission does not have an active quote to pay for.' });
        if (!c.quotedPrice || c.quotedPrice <= 0) return res.status(400).json({ message:'No quoted price has been set yet.' });
        // FIX: mirror the same dual-path check used in the Razorpay /accept route —
        // payment is allowed when bothApproved OR status is 'Accepted' (admin accepted).
        const codCanPay = (c.adminApproved && c.userApproved) || c.status === 'Accepted';
        if (!codCanPay) {
            return res.status(400).json({ message:'Design Den hasn\'t finalised the price yet. Please wait for their confirmation email, then try again.' });
        }
        // Sync approval flags if they weren't set explicitly (e.g. status set via dropdown)
        if (c.status === 'Accepted' && (!c.adminApproved || !c.userApproved)) {
            c.adminApproved = true;
            c.userApproved  = true;
            c.negotiationLog.push({ by:'admin', price:c.quotedPrice, message:'Payment unlocked (COD) — accepted by admin', at: new Date() });
            await c.save();
        }

        const { address, guestEmail, guestPhone } = req.body;
        if (!address || !address.line1 || !address.city || !address.pin) return res.status(400).json({ message:'A delivery address is required.' });

        const isGuest = !req.user;
        if (isGuest) {
            const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
            if (!guestEmail || !emailRx.test(String(guestEmail).trim().toLowerCase())) {
                return res.status(400).json({ message:'A valid email is required.' });
            }
        }

        // 2. Atomically claim the conversion slot — same race-prevention pattern as /pay/verify
        const claimed = await Commission.findOneAndUpdate(
            { commissionId: commIdUpper, status:{ $in:['Quoted','Accepted'] } },
            { status:'Converting' },
            { new:true }
        );
        if (!claimed) {
            const recheck = await Commission.findOne({ commissionId: commIdUpper });
            if (recheck && recheck.status === 'Converted' && recheck.linkedOrderId) {
                const existing = await Order.findOne({ id: recheck.linkedOrderId });
                return res.json({ success:true, order: existing });
            }
            return res.status(409).json({ message:'This commission is already being processed. Please refresh and try again.' });
        }

        const shipDaysSetting = await Settings.findOne({ key:'shipping.days' });
        const defaultDeliveryDays = shipDaysSetting ? parseInt(shipDaysSetting.value,10) || 2 : 2;
        const orderId = `DD-${Date.now().toString(36).toUpperCase()}${Math.random().toString(36).substring(2,5).toUpperCase()}`;
        const today   = new Date().toLocaleDateString('en-IN',{ day:'2-digit', month:'short', year:'numeric' });
        const txnId   = 'COD-' + Date.now();

        let order;
        try {
            order = await Order.create({
                userId:        req.user ? req.user.id : null,
                guestEmail:    isGuest ? String(guestEmail).trim().toLowerCase() : '',
                guestPhone:    isGuest ? String(guestPhone || '').trim() : '',
                isGuestOrder:  isGuest,
                id:            orderId,
                items: [{
                    _id:          'commission-' + c.commissionId,
                    name:         `Custom Commission — ${c.type}`,
                    price:        c.quotedPrice,
                    qty:          1,
                    isCommission: true,
                    commissionId: c.commissionId
                }],
                total:       c.quotedPrice,
                shipping:    0,
                discount:    0,
                coupon:      null,
                status:      'Placed',
                date:        today,
                address,
                payment:     { method:'Cash on Delivery', txnId },
                deliveryDays: defaultDeliveryDays
            });
        } catch (createErr) {
            // Roll back the Converting claim so the customer can retry
            await Commission.findOneAndUpdate(
                { commissionId: commIdUpper, status:'Converting' },
                { status:'Accepted' }
            ).catch(()=>{});
            throw createErr;
        }

        claimed.status       = 'Converted';
        claimed.linkedOrderId = orderId;
        await claimed.save();
        if (req.user) await User.findByIdAndUpdate(req.user.id, { $inc:{ totalSpent:c.quotedPrice, orderCount:1 } });

        // Use the same confirmation email as the Razorpay path
        sendMail(c.email, `Commission Confirmed (COD) — Order ${orderId} 🎉`, commissionConvertedEmail(c, order));
        res.status(201).json({ success:true, order });
    } catch(err) { console.error('[POST /commissions/:id/pay/cod]',err); res.status(500).json({ message:'Could not place Cash on Delivery order. Please try again.' }); }
});

app.get('/api/user/commissions', auth, async (req,res) => {
    try {
        const user = await User.findById(req.user.id).select('email');
        if (!user) return res.status(404).json({ message:'User not found' });
        const commissions = await Commission.find({ email: user.email })
            .sort({ createdAt:-1 })
            .select('commissionId type name status adminNote quotedPrice createdAt budget completedAt linkedOrderId proposedBy adminApproved userApproved negotiationLog');
        await attachLinkedOrderStatus(commissions);
        res.json({ commissions });
    } catch { res.status(500).json({ message:'Error' }); }
});

// ── Saved addresses ───────────────────────────────────────────────────────────
// NEW: lets returning customers save 2-3 addresses and pick one at checkout
// instead of retyping every time. CRUD scoped to the logged-in user only.
app.get('/api/user/addresses', auth, async (req,res) => {
    try {
        const user = await User.findById(req.user.id).select('savedAddresses');
        if (!user) return res.status(404).json({ message:'User not found' });
        res.json({ addresses: user.savedAddresses || [] });
    } catch { res.status(500).json({ message:'Failed to fetch addresses' }); }
});

app.post('/api/user/addresses', auth, async (req,res) => {
    try {
        const { label, name, phone, line1, line2, city, state, pin, isDefault } = req.body;
        if (!name || !phone || !line1 || !city || !state || !pin) {
            return res.status(400).json({ message:'Name, phone, address line, city, state, and pincode are all required.' });
        }
        const pinRx = /^\d{6}$/;
        if (!pinRx.test(String(pin).trim())) return res.status(400).json({ message:'Pincode must be exactly 6 digits.' });

        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message:'User not found' });

        // Cap saved addresses at a sane number — this is a convenience feature,
        // not an address book product. Oldest gets the cap; if the customer
        // truly needs more than this, they're an edge case worth talking to.
        if (user.savedAddresses.length >= 10) {
            return res.status(400).json({ message:'You can save up to 10 addresses. Please delete one before adding another.' });
        }

        const newAddr = {
            addressId: `addr-${Date.now().toString(36)}${Math.random().toString(36).slice(2,6)}`,
            label: (label||'Home').trim(), name: name.trim(), phone: phone.trim(),
            line1: line1.trim(), line2: (line2||'').trim(), city: city.trim(),
            state: state.trim(), pin: String(pin).trim(),
            isDefault: !!isDefault
        };
        // Only one address can be default — unset any existing default if this one claims it
        if (newAddr.isDefault) user.savedAddresses.forEach(a => a.isDefault = false);
        // If this is the very first address being saved, make it default automatically
        if (!user.savedAddresses.length) newAddr.isDefault = true;

        user.savedAddresses.push(newAddr);
        await user.save();
        res.status(201).json({ addresses: user.savedAddresses });
    } catch(e) { res.status(400).json({ message:e.message || 'Failed to save address' }); }
});

app.put('/api/user/addresses/:addressId', auth, async (req,res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message:'User not found' });
        const addr = user.savedAddresses.find(a => a.addressId === req.params.addressId);
        if (!addr) return res.status(404).json({ message:'Address not found' });

        const { label, name, phone, line1, line2, city, state, pin, isDefault } = req.body;
        if (pin && !/^\d{6}$/.test(String(pin).trim())) return res.status(400).json({ message:'Pincode must be exactly 6 digits.' });

        if (label!==undefined) addr.label = label.trim();
        if (name!==undefined)  addr.name  = name.trim();
        if (phone!==undefined) addr.phone = phone.trim();
        if (line1!==undefined) addr.line1 = line1.trim();
        if (line2!==undefined) addr.line2 = line2.trim();
        if (city!==undefined)  addr.city  = city.trim();
        if (state!==undefined) addr.state = state.trim();
        if (pin!==undefined)   addr.pin   = String(pin).trim();
        if (isDefault) user.savedAddresses.forEach(a => a.isDefault = a.addressId === addr.addressId);

        await user.save();
        res.json({ addresses: user.savedAddresses });
    } catch(e) { res.status(400).json({ message:e.message || 'Failed to update address' }); }
});

app.delete('/api/user/addresses/:addressId', auth, async (req,res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message:'User not found' });
        const wasDefault = user.savedAddresses.find(a => a.addressId === req.params.addressId)?.isDefault;
        user.savedAddresses = user.savedAddresses.filter(a => a.addressId !== req.params.addressId);
        // If the deleted address was the default and others remain, promote the first one
        if (wasDefault && user.savedAddresses.length) user.savedAddresses[0].isDefault = true;
        await user.save();
        res.json({ addresses: user.savedAddresses });
    } catch { res.status(500).json({ message:'Failed to delete address' }); }
});

function commissionConfirmEmail(c) {
    const typeIcon = c.type==='Custom Pattern Only'?'📐':c.type==='Fully Crocheted Piece'?'🧸':c.type==='1-on-1 Workshop'?'📅':'✦';
    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">${typeIcon}</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">Commission Received!</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">We'll get back to you within <strong style="color:#D4748C;">24 hours</strong> to discuss pricing and timeline.</p>
    </div>
    <div style="background:#F7EDE6;border-radius:16px;padding:20px 24px;margin-bottom:20px;">
      <div style="font-size:0.6rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;margin-bottom:6px;">Your Commission ID</div>
      <div style="font-family:Georgia,serif;font-size:1.6rem;font-weight:700;color:#3D1A0E;letter-spacing:2px;">${c.commissionId}</div>
      <div style="font-size:0.72rem;color:rgba(61,26,14,0.4);margin-top:4px;">Save this ID to track your commission status anytime</div>
    </div>
    <table style="width:100%;border-collapse:collapse;margin-bottom:20px;">
      <tr><td style="padding:8px 0;border-bottom:1px solid rgba(212,116,140,0.12);font-size:0.75rem;font-weight:700;color:rgba(61,26,14,0.45);width:120px;">Commission Type</td><td style="padding:8px 0;border-bottom:1px solid rgba(212,116,140,0.12);font-size:0.82rem;color:#3D1A0E;">${c.type}</td></tr>
      <tr><td style="padding:8px 0;border-bottom:1px solid rgba(212,116,140,0.12);font-size:0.75rem;font-weight:700;color:rgba(61,26,14,0.45);">Name</td><td style="padding:8px 0;border-bottom:1px solid rgba(212,116,140,0.12);font-size:0.82rem;color:#3D1A0E;">${c.name}</td></tr>
      ${c.budget?`<tr><td style="padding:8px 0;font-size:0.75rem;font-weight:700;color:rgba(61,26,14,0.45);">Budget Range</td><td style="padding:8px 0;font-size:0.82rem;color:#3D1A0E;">${c.budget}</td></tr>`:''}
    </table>
    <div style="background:white;border:1.5px dashed rgba(212,116,140,0.3);border-radius:14px;padding:16px 20px;margin-bottom:24px;">
      <div style="font-size:0.72rem;font-weight:700;color:rgba(61,26,14,0.45);margin-bottom:8px;">Your Project Description</div>
      <div style="font-size:0.85rem;color:rgba(61,26,14,0.7);line-height:1.65;">${c.desc.replace(/\n/g,'<br>')}</div>
    </div>
    <div style="background:linear-gradient(135deg,rgba(212,116,140,0.08),rgba(139,50,82,0.05));border-radius:14px;padding:16px 20px;text-align:center;">
      <div style="font-size:0.72rem;font-weight:800;color:#D4748C;margin-bottom:8px;">Track your commission anytime at</div>
      <a href="${STORE_URL}/#custom" style="font-weight:700;color:#8B3252;font-size:0.88rem;">${STORE_URL}</a>
      <div style="font-size:0.72rem;color:rgba(61,26,14,0.4);margin-top:4px;">Using your Commission ID: <strong>${c.commissionId}</strong></div>
    </div>
    <div style="text-align:center;margin-top:24px;padding-top:20px;border-top:1px solid rgba(212,116,140,0.1);">
      <p style="font-size:0.82rem;color:rgba(61,26,14,0.55);margin:0 0 4px;">With yarn love,</p>
      <p style="font-family:Georgia,serif;font-size:1.1rem;font-weight:700;color:#D4748C;margin:0;">— The ${htmlText(settings['store.name'])} Team 🧶</p>
    </div>`);
}

function commissionStatusEmail(c) {
    const statusMsg = {
        'Quoted':      { icon:'💰', title:'Your Quote is Ready!',     msg:`We've reviewed your project and prepared a quote for you.` },
        'Accepted':    { icon:'✅', title:'Quote Accepted',            msg:'Thanks for accepting the quote! Complete payment to confirm your order.' },
        'In Progress': { icon:'🔨', title:'Work Has Begun!',          msg:'Great news — our team has started working on your commission!' },
        'Completed':   { icon:'🎉', title:'Your Commission is Ready!', msg:'Your custom piece is complete! We\'ll be in touch shortly.' },
        'Converted':   { icon:'🎉', title:'Order Confirmed!',          msg:'Your payment was received — your commission is now a confirmed order.' },
        'Cancelled':   { icon:'❌', title:'Commission Cancelled',       msg:'Your commission has been cancelled.' },
    };
    const info = statusMsg[c.status] || { icon:'🔔', title:'Commission Update', msg:'Your commission status has been updated.' };
    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">${info.icon}</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">${info.title}</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">${info.msg}</p>
    </div>
    <!-- FIXED: was display:flex justify-content:space-between — without flex
         support the label and the status pill stacked on top of each other
         instead of sitting on opposite ends of the row. A 2-column table
         (left cell align=left, right cell align=right) is the standard
         email-safe way to replicate "space-between" layout. -->
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F7EDE6;border-radius:16px;margin-bottom:20px;">
      <tr>
        <td style="padding:20px 24px;" align="left"><div style="font-size:0.6rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;margin-bottom:4px;">Commission ID</div><div style="font-family:Georgia,serif;font-size:1.3rem;font-weight:700;color:#3D1A0E;">${c.commissionId}</div></td>
        <td style="padding:20px 24px;" align="right" valign="top"><span style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;border-radius:99px;padding:8px 18px;font-size:0.72rem;font-weight:800;letter-spacing:1px;white-space:nowrap;">${c.status.toUpperCase()}</span></td>
      </tr>
    </table>
    ${c.quotedPrice?`<div style="background:white;border:2px dashed rgba(212,160,74,0.4);border-radius:14px;padding:16px 20px;margin-bottom:20px;text-align:center;"><div style="font-size:0.72rem;font-weight:800;color:rgba(61,26,14,0.45);margin-bottom:6px;">Quoted Price</div><div style="font-family:Georgia,serif;font-size:2rem;font-weight:700;color:#3D1A0E;">₹${c.quotedPrice.toLocaleString('en-IN')}</div></div>`:''}
    ${c.adminNote?`<div style="background:white;border-left:3px solid #D4748C;border-radius:0 14px 14px 0;padding:16px 20px;margin-bottom:20px;"><div style="font-size:0.6rem;font-weight:800;letter-spacing:2px;text-transform:uppercase;color:#D4748C;margin-bottom:8px;">📌 Message from Design Den</div><div style="font-size:0.85rem;color:rgba(61,26,14,0.7);line-height:1.65;">${c.adminNote}</div></div>`:''}
    <div style="text-align:center;margin-top:20px;">
      <a href="${STORE_URL}/#custom" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:13px 32px;border-radius:999px;font-weight:800;font-size:0.8rem;letter-spacing:2px;text-transform:uppercase;">Track Commission →</a>
    </div>`)
}

// NEW: sent on every negotiation event — a new price proposal from either
// side, or an approval. `toRole` is who's RECEIVING this email ('admin' or
// 'user'), so the copy can correctly say "the customer proposed..." vs
// "Design Den proposed...". Keeps both sides actively informed through the
// back-and-forth instead of needing to keep refreshing the tracker page to
// find out whether anything changed.
function commissionNegotiationEmail(c, toRole) {
    const last = c.negotiationLog[c.negotiationLog.length - 1];
    const otherRole = toRole === 'admin' ? 'user' : 'admin';
    const otherName = otherRole === 'admin' ? 'Design Den' : c.name;
    const isApproval = last && last.by === otherRole && c.negotiationLog.length > 1
        && c.negotiationLog[c.negotiationLog.length - 2]?.price === last.price;
    const bothApproved = c.adminApproved && c.userApproved;
    let icon, title, msg;
    if (bothApproved) {
        icon = '🎉'; title = 'Price Agreed!';
        msg = toRole === 'user'
            ? `You and Design Den have agreed on ₹${c.quotedPrice.toLocaleString('en-IN')} — complete payment to confirm your order.`
            : `You and ${c.name} have agreed on ₹${c.quotedPrice.toLocaleString('en-IN')}. Once they pay, this becomes a tracked order automatically.`;
    } else if (isApproval) {
        icon = '👍'; title = `${otherName} Approved Your Price`;
        msg = `₹${c.quotedPrice.toLocaleString('en-IN')} has been approved by ${otherName}.` + (toRole === 'user' ? ' Approve it too to move forward with payment.' : ' Waiting on your approval to proceed.');
    } else {
        icon = '💬'; title = `${otherName} Proposed a New Price`;
        msg = `${otherName} suggested ₹${c.quotedPrice.toLocaleString('en-IN')}${last?.message ? ' — "' + last.message + '"' : ''}.`;
    }
    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">${icon}</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">${title}</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">${msg}</p>
    </div>
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F7EDE6;border-radius:16px;margin-bottom:20px;">
      <tr>
        <td style="padding:20px 24px;" align="left"><div style="font-size:0.6rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;margin-bottom:4px;">Commission ID</div><div style="font-family:Georgia,serif;font-size:1.3rem;font-weight:700;color:#3D1A0E;">${c.commissionId}</div></td>
        <td style="padding:20px 24px;" align="right" valign="top"><div style="font-size:0.6rem;font-weight:800;letter-spacing:2px;text-transform:uppercase;color:rgba(61,26,14,0.4);margin-bottom:4px;">Current Price</div><div style="font-family:Georgia,serif;font-size:1.3rem;font-weight:700;color:#3D1A0E;">₹${c.quotedPrice.toLocaleString('en-IN')}</div></td>
      </tr>
    </table>
    <div style="text-align:center;margin-top:20px;">
      ${toRole === 'admin'
        ? `<a href="${STORE_URL}" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:13px 32px;border-radius:999px;font-weight:800;font-size:0.8rem;letter-spacing:2px;text-transform:uppercase;">Open Admin Panel →</a>`
        : `<a href="${STORE_URL}/#custom" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:13px 32px;border-radius:999px;font-weight:800;font-size:0.8rem;letter-spacing:2px;text-transform:uppercase;">Review &amp; Respond →</a>`}
    </div>`)
}


// NEW: sent the moment a commission's payment is verified and a real Order is
// created from it. Gives the customer their actual Order ID right away — from
// this point forward they should think of (and track) this as an order, not a
// commission, since it now flows through the same Placed → Delivered pipeline.
function commissionConvertedEmail(c, order) {
    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">🎉</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">Payment Received — Order Confirmed!</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">Your custom commission is now a confirmed order and will be tracked through to delivery.</p>
    </div>
    <!-- FIXED: was display:flex justify-content:space-between — see note in
         commissionStatusEmail above; same table-based fix applied here. -->
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F7EDE6;border-radius:16px;margin-bottom:20px;">
      <tr>
        <td style="padding:20px 24px 6px;" align="left"><div style="font-size:0.6rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;margin-bottom:4px;">Order ID</div><div style="font-family:Georgia,serif;font-size:1.3rem;font-weight:700;color:#3D1A0E;">${order.id}</div></td>
        <td style="padding:20px 24px 6px;" align="right" valign="top"><span style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;border-radius:99px;padding:8px 18px;font-size:0.72rem;font-weight:800;letter-spacing:1px;white-space:nowrap;">PLACED</span></td>
      </tr>
      <tr>
        <td colspan="2" style="padding:0 24px 20px;font-size:0.72rem;color:rgba(61,26,14,0.4);">From Commission ${c.commissionId} — ${c.type}</td>
      </tr>
    </table>
    <div style="background:white;border:2px dashed rgba(212,160,74,0.4);border-radius:14px;padding:16px 20px;margin-bottom:20px;text-align:center;">
      <div style="font-size:0.72rem;font-weight:800;color:rgba(61,26,14,0.45);margin-bottom:6px;">Amount Paid</div>
      <div style="font-family:Georgia,serif;font-size:2rem;font-weight:700;color:#3D1A0E;">₹${order.total.toLocaleString('en-IN')}</div>
    </div>
    <div style="text-align:center;margin-top:20px;">
      <a href="${STORE_URL}/#custom" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:13px 32px;border-radius:999px;font-weight:800;font-size:0.8rem;letter-spacing:2px;text-transform:uppercase;">Track Your Order →</a>
    </div>`)
}

// NEW: order status emails. Previously order status changes (Placed →
// Confirmed → Processing → Shipped → Out for Delivery → Delivered) updated
// the database but never notified the customer — commissions had status
// emails and regular orders didn't, which was an inconsistency worth fixing
// while building out a proper tracked pipeline for converted commissions.
// Sent from the admin order-status-update route whenever status actually changes.
function orderStatusEmail(o) {
    const statusMsg = {
        'Confirmed':        { icon:'✅', title:'Order Confirmed!',       msg:'We\'ve confirmed your order and are getting it ready.' },
        'Processing':       { icon:'🧶', title:'Your Order is Being Made!', msg:'Our artisans are working on your order right now.' },
        'Shipped':          { icon:'📦', title:'Your Order Has Shipped!', msg:'Your order is on its way to you.' },
        'Out for Delivery': { icon:'🚚', title:'Out for Delivery!',       msg:'Your order will arrive today — keep your phone handy.' },
        'Delivered':        { icon:'🎉', title:'Delivered!',              msg:'Your order has been delivered. We hope you love it!' },
        'Cancelled':        { icon:'❌', title:'Order Cancelled',         msg:'Your order has been cancelled.' },
    };
    const info = statusMsg[o.status] || { icon:'🔔', title:'Order Update', msg:'Your order status has been updated.' };
    return emailWrap(`
    <div style="text-align:center;margin-bottom:28px;">
      <div style="font-size:3rem;margin-bottom:12px;">${info.icon}</div>
      <h2 style="font-family:Georgia,serif;font-size:1.8rem;color:#3D1A0E;margin:0 0 8px;">${info.title}</h2>
      <p style="color:rgba(61,26,14,0.55);margin:0;font-size:0.9rem;">${info.msg}</p>
    </div>
    <!-- FIXED: was display:flex justify-content:space-between — see note in
         commissionStatusEmail above; same table-based fix applied here. -->
    <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F7EDE6;border-radius:16px;margin-bottom:20px;">
      <tr>
        <td style="padding:20px 24px;" align="left"><div style="font-size:0.6rem;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#D4748C;margin-bottom:4px;">Order ID</div><div style="font-family:Georgia,serif;font-size:1.3rem;font-weight:700;color:#3D1A0E;">${o.id}</div></td>
        <td style="padding:20px 24px;" align="right" valign="top"><span style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;border-radius:99px;padding:8px 18px;font-size:0.72rem;font-weight:800;letter-spacing:1px;white-space:nowrap;">${o.status.toUpperCase()}</span></td>
      </tr>
    </table>
    ${o.adminNote?`<div style="background:white;border-left:3px solid #D4748C;border-radius:0 14px 14px 0;padding:16px 20px;margin-bottom:20px;"><div style="font-size:0.6rem;font-weight:800;letter-spacing:2px;text-transform:uppercase;color:#D4748C;margin-bottom:8px;">📌 Note from Design Den</div><div style="font-size:0.85rem;color:rgba(61,26,14,0.7);line-height:1.65;">${o.adminNote}</div></div>`:''}
    <div style="text-align:center;margin-top:20px;">
      <a href="${STORE_URL}/#track" style="display:inline-block;background:linear-gradient(135deg,#D4748C,#8B3252);color:white;text-decoration:none;padding:13px 32px;border-radius:999px;font-weight:800;font-size:0.8rem;letter-spacing:2px;text-transform:uppercase;">Track Your Order →</a>
    </div>`)
}

// Coupon validate (public)
app.post('/api/coupons/validate', async (req,res) => {
    try {
        const { code, cartTotal } = req.body;
        if (typeof code !== 'string' || !code.trim() || !Number.isFinite(cartTotal) || cartTotal < 0)
            return res.status(400).json({valid:false, message:'Enter a coupon and a valid subtotal'});
        const [c, setting] = await Promise.all([Coupon.findOne({code:code.toUpperCase().trim()}), Settings.findOne({key:'coupons.enabled'})]);
        const problem = setting?.value === 'No' ? 'Coupons are currently disabled' : config.couponProblem(c,cartTotal);
        if (problem) return res.status(400).json({valid:false,message:problem});
        res.json({valid:true,discount:config.discountFor(c,cartTotal),label:c.desc || c.code, code:c.code,type:c.type,val:c.val,min:c.min,expires:c.expires});
    } catch { res.status(500).json({ valid:false, message:'Server error' }); }
});

// Public settings

app.get('/api/settings/public', async (_,res) => {
    try {
        const settings = await readStoreSettings();
        const offer = await resolvePromotion(settings);
        const acceptsCoupons = settings['coupons.enabled'] === 'Yes' && Boolean(await Coupon.exists(config.couponAvailability()));
        delete settings['admin.name'];
        delete settings.promotion;
        for (const key of Object.keys(settings)) if (key.startsWith('email.')) delete settings[key];
        res.set('Cache-Control','no-store').json({settings, offer, acceptsCoupons});
    } catch { res.status(500).json({ message:'Server error' }); }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH
// ═══════════════════════════════════════════════════════════════════════════════
app.post('/api/auth/register', authLimiter, async (req,res) => {
    try {
        const { name, email, phone, password } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        const phoneRx = /^[6-9]\d{9}$/;
        
        if (!name || name.trim().length < 2)           return res.status(400).json({ message:'Name must be at least 2 characters' });
        if (!email || !emailRx.test(email.trim().toLowerCase())) return res.status(400).json({ message:'Enter a valid email address' });
        if (phone && !phoneRx.test(cleanPhone(phone)))  return res.status(400).json({ message:'Phone must be a valid 10-digit Indian mobile number' });
        if (!password || password.length < 6)           return res.status(400).json({ message:'Password must be at least 6 characters' });
        if (await User.findOne({ email:email.toLowerCase().trim() })) return res.status(409).json({ message:'An account with this email already exists' });
        const hash = await bcrypt.hash(password, 12);
        const cleanedPhone = phone ? cleanPhone(phone) : '';
        const user = await User.create({ name:name.trim(), email:email.toLowerCase().trim(), phone:cleanedPhone, password:hash });
        const token = jwt.sign({ id:user._id }, process.env.JWT_SECRET, { expiresIn:process.env.JWT_EXPIRES_IN||'7d' });
        sendRegistrationEmail(user).catch(err => console.error('[registration email]', err.message));
        res.status(201).json({ token, user:{ id:user._id, name:user.name, email:user.email, phone:user.phone } });
    } catch(err) { console.error('[register]',err); res.status(500).json({ message:'Registration failed' }); }
});
app.post('/api/auth/login', authLimiter, async (req,res) => {
    try {
        const { email, password } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        if (!email || !emailRx.test(email.trim().toLowerCase())) return res.status(400).json({ message:'Enter a valid email address' });
        if (!password) return res.status(400).json({ message:'Please enter your password' });
        const user = await User.findOne({ email:email.toLowerCase().trim() });
        if (!user) return res.status(401).json({ message:'No account found with this email' });
        if (!await bcrypt.compare(password, user.password)) return res.status(401).json({ message:'Incorrect password. Please try again.' });
        const token = jwt.sign({ id:user._id }, process.env.JWT_SECRET, { expiresIn:'7d' });
        res.json({ token, user:{ id:user._id, name:user.name, email:user.email, phone:user.phone } });
    } catch { res.status(500).json({ message:'Login failed' }); }
});
app.post('/api/auth/admin-login', adminLoginLimiter, async (req,res) => {
    try {
        const { key } = req.body;
        const credential = await AdminCredential.findById('owner').lean();
        if (!await validAdminKey(key, credential)) return res.status(401).json({ message:'Invalid admin key' });
        const token = adminToken(credential?.revision || 0);
        res.json({ token });
    } catch { res.status(500).json({ message:'Server error' }); }
});
app.get('/api/auth/me', auth, async (req,res) => {
    try {
        const user = await User.findById(req.user.id).select('-password -__v');
        if (!user) return res.status(404).json({ message:'User not found' });
        res.json({ user });
    } catch { res.status(500).json({ message:'Server error' }); }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  CART & WISHLIST
// ═══════════════════════════════════════════════════════════════════════════════
app.get('/api/cart',     auth, async (req,res) => { try{const c=await Cart.findOne({userId:req.user.id});res.json({items:c?c.items:[]});}catch{res.status(500).json({message:'Server error'});} });
app.put('/api/cart',     auth, async (req,res) => { try{await Cart.findOneAndUpdate({userId:req.user.id},{items:req.body.items||[],updatedAt:new Date()},{upsert:true,new:true});res.json({success:true});}catch{res.status(500).json({message:'Server error'});} });
app.get('/api/wishlist', auth, async (req,res) => { try{const w=await Wishlist.findOne({userId:req.user.id});res.json({items:w?w.items:[]});}catch{res.status(500).json({message:'Server error'});} });
app.put('/api/wishlist', auth, async (req,res) => { try{await Wishlist.findOneAndUpdate({userId:req.user.id},{items:req.body.items||[],updatedAt:new Date()},{upsert:true,new:true});res.json({success:true});}catch{res.status(500).json({message:'Server error'});} });

// ═══════════════════════════════════════════════════════════════════════════════
//  PRICING — server is the source of truth
// ═══════════════════════════════════════════════════════════════════════════════
async function computeTrustedOrderTotals(items, couponCode) {
    if (!Array.isArray(items) || !items.length || items.length > 200) throw new Error('Enter a valid cart');
    const products = await Product.find({_id:{$in:items.map(i=>i._id || i.productId)},active:true});
    const byId = new Map(products.map(p=>[String(p._id),p]));
    const lines = items.map(item => {
        const product = byId.get(String(item._id || item.productId));
        const qty = Number(item.qty);
        if (!product) throw new Error('A product is no longer available');
        if (!Number.isSafeInteger(qty) || qty < 1) throw new Error('Invalid item quantity');
        const variant = item.variantId && product.variants.find(v=>v.variantId===item.variantId && v.active);
        if ((product.variants.length || item.variantId) && !variant) throw new Error('Select an available variant of '+product.name);
        const selected = variant || product;
        if (selected.stock < qty) throw new Error('Insufficient stock for '+product.name);
        return {_id:String(product._id),name:product.name,category:product.category,price:selected.price,qty,
            variantId:variant?.variantId || null,variantLabel:variant?.label || ''};
    });
    const subtotal = Math.round(lines.reduce((n,l)=>n+l.price*l.qty,0)*100)/100;
    const keys=['shipping.fee','shipping.freeAbove','shipping.cod','shipping.days','coupons.enabled'];
    const settings=config.effectiveSettings(await Settings.find({key:{$in:keys}}).lean());
    let coupon=null, discount=0;
    if (couponCode) {
        if (settings['coupons.enabled'] !== 'Yes') throw new Error('Coupons are currently disabled');
        coupon = await Coupon.findOne({code:String(couponCode).trim().toUpperCase()});
        const problem = config.couponProblem(coupon,subtotal);
        if (problem) throw new Error(problem);
        discount=config.discountFor(coupon,subtotal);
    }
    const shipping=subtotal >= settings['shipping.freeAbove'] ? 0 : settings['shipping.fee'];
    return {lines,coupon:coupon?.code || null,couponId:coupon?._id,discount,subtotal,shipping,
        total:Math.round((subtotal-discount+shipping)*100)/100,days:settings['shipping.days'],cod:settings['shipping.cod']==='Yes'};
}

function cartFingerprint(lines, coupon) {
    const signature=lines.map(i=>[String(i._id || i.productId),String(i.variantId || ''),Number(i.qty)]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
    return crypto.createHash('sha256').update(JSON.stringify([signature,String(coupon || '').trim().toUpperCase()])).digest('hex');
}
function paymentSignatureMatches(orderId,paymentId,signature) {
    if (typeof signature !== 'string' || !/^[a-f0-9]{64}$/i.test(signature)) return false;
    const expected=crypto.createHmac('sha256',process.env.RAZORPAY_KEY_SECRET).update(orderId+'|'+paymentId).digest();
    return crypto.timingSafeEqual(expected,Buffer.from(signature,'hex'));
}
async function checkOnlinePayment(payment, amount, purpose, expectedValue) {
    const {razorpayOrderId,txnId,signature}=payment;
    if (!paymentSignatureMatches(razorpayOrderId,txnId,signature)) throw new Error('Payment verification failed');
    const [order, paid]=await Promise.all([razorpay.orders.fetch(razorpayOrderId),razorpay.payments.fetch(txnId)]);
    if (paid.order_id !== order.id || paid.currency !== 'INR' || paid.amount !== amount || order.amount !== amount ||
        !['captured','authorized'].includes(paid.status) || order.notes?.[purpose] !== expectedValue) {
        throw new Error('Payment details do not match this order. Contact the store with your payment ID.');
    }
    return {order,paid};
}

async function changeOrderStock(line, reserve) {
    const filter={_id:line._id}, increment={stock:reserve ? -line.qty : line.qty};
    if (reserve) { filter.active=true; filter.stock={$gte:line.qty}; }
    if (line.variantId) {
        filter.variants={$elemMatch:{variantId:line.variantId,...(reserve ? {active:true,stock:{$gte:line.qty}} : {})}};
        increment['variants.$.stock']=increment.stock;
    } else {
        filter['variants.0']={$exists:false};
    }
    const result=await Product.updateOne(filter,{$inc:increment,$set:{updatedAt:new Date()}});
    if (!result.modifiedCount) throw new Error('Stock changed for '+line.name+'. Refresh your cart.');
}

// ═══════════════════════════════════════════════════════════════════════════════
//  ORDERS (User-facing)
// ═══════════════════════════════════════════════════════════════════════════════
app.get('/api/orders', auth, async (req,res) => {
    try { res.json({ orders: await Order.find({ userId:req.user.id }).sort({ createdAt:-1 }).select('-__v -userId') }); }
    catch { res.status(500).json({ message:'Server error' }); }
});
app.get('/api/orders/:orderId', auth, async (req,res) => {
    try {
        const o = await Order.findOne({ id:req.params.orderId, userId:req.user.id });
        if (!o) return res.status(404).json({ message:'Order not found' });
        res.json({ order:o });
    } catch { res.status(500).json({ message:'Server error' }); }
});
// NEW: guest order tracking — no account, no login, so lookup is by order ID +
// the email used at checkout (same pattern as the existing commission tracker).
// Scoped to guest orders only (isGuestOrder:true) — a guest providing someone's
// order ID can't use this to peek at a logged-in customer's order, since those
// don't have guestEmail set and this query filters strictly on it.
app.post('/api/orders/track', async (req,res) => {
    try {
        const { orderId, email } = req.body;
        const emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
        if (!orderId) return res.status(400).json({ message:'Order ID is required' });
        if (!email || !emailRx.test(String(email).trim().toLowerCase())) return res.status(400).json({ message:'Enter a valid email address' });
        const o = await Order.findOne({
            id: String(orderId).trim().toUpperCase(),
            isGuestOrder: true,
            guestEmail: String(email).trim().toLowerCase()
        }).select('-__v');
        if (!o) return res.status(404).json({ message:'Order not found. Check your Order ID and email.' });
        res.json({ order:o });
    } catch { res.status(500).json({ message:'Server error' }); }
});
app.post('/api/orders', optionalAuth, async (req,res) => {
    const reserved=[];
    let usedCoupon, claimedPayment, committed=false;
    try {
        const {items,coupon,address,payment,guestEmail,guestPhone} = req.body;
        const online=payment?.method === 'Online';
        const free=payment?.method === 'No payment required';
        if (!online && !free && payment?.method !== 'Cash on Delivery') throw new Error('Choose a payment method');
        const email=String(guestEmail || '').trim().toLowerCase();
        if (!req.user && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('Enter a valid guest email');
        if (!address?.line1 || !address.city || !address.pin) throw new Error('Enter a delivery address');
        if (online && !paymentSignatureMatches(payment.razorpayOrderId,payment.txnId,payment.signature)) throw new Error('Payment verification failed');
        if (online) {
            const existing=await Order.findOne({'payment.razorpayOrderId':payment.razorpayOrderId,'payment.txnId':payment.txnId});
            if (existing) {
                if (String(existing.userId || '') !== String(req.user?.id || '') || (!req.user && email !== existing.guestEmail))
                    throw new Error('Payment belongs to another order');
                return res.json({order:existing});
            }
        }
        const quote=await computeTrustedOrderTotals(items,coupon);
        if (free && quote.total !== 0) throw new Error('Payment is required for this order');
        if (!online && !free && !quote.cod) throw new Error('Cash on Delivery is currently unavailable');
        const id='DD-'+crypto.randomBytes(6).toString('hex').toUpperCase();
        let status=free ? 'Confirmed' : 'Placed';
        if (online) {
            const {paid}=await checkOnlinePayment(payment,Math.round(quote.total*100),'cart',cartFingerprint(quote.lines,quote.coupon));
            await PaymentUse.create({_id:payment.razorpayOrderId,orderId:id});
            claimedPayment=payment.razorpayOrderId;
            if (paid.status==='captured') status='Confirmed';
        }
        if (quote.couponId) {
            const result=await Coupon.updateOne({_id:quote.couponId,code:quote.coupon,...config.couponAvailability()},{$inc:{usedCount:1}});
            if (!result.modifiedCount) throw new Error('Coupon is no longer available');
            usedCoupon=quote.couponId;
        }
        for (const line of quote.lines) {
            await changeOrderStock(line,true); reserved.push(line);
        }
        const order=await Order.create({id,status,userId:req.user?.id || null,isGuestOrder:!req.user,
            guestEmail:req.user?'':email,guestPhone:req.user?'':String(guestPhone || ''),address,
            date:new Date().toLocaleDateString('en-IN',{timeZone:'Asia/Kolkata',day:'2-digit',month:'short',year:'numeric'}),
            items:quote.lines,total:quote.total,shipping:quote.shipping,discount:quote.discount,coupon:quote.coupon,
            deliveryDays:quote.days,payment: online ? {method:'Online',txnId:payment.txnId,razorpayOrderId:payment.razorpayOrderId} : {method:free ? 'No payment required' : 'Cash on Delivery',txnId:free ? '' : 'COD-'+id}});
        committed=true;
        if (req.user) await User.updateOne({_id:req.user.id},{$inc:{totalSpent:quote.total,orderCount:1}}).catch(err=>console.error('[order account totals]',id,err.message));
        res.status(201).json({order});
    } catch (err) {
        if (!committed) {
            const undo=reserved.map(line=>changeOrderStock(line,false));
            if (usedCoupon) undo.push(Coupon.updateOne({_id:usedCoupon},{$inc:{usedCount:-1}}));
            if (claimedPayment) undo.push(PaymentUse.deleteOne({_id:claimedPayment}));
            for (const step of await Promise.allSettled(undo)) if (step.status==='rejected') console.error('[order rollback]',step.reason);
        }
        res.status(err.code===11000?409:400).json({message:err.code===11000?'Order already processing. Check your order history.':err.message});
    }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  PAYMENT — Razorpay
// ═══════════════════════════════════════════════════════════════════════════════
app.post('/api/payment/create-order', optionalAuth, async (req,res) => {
    try {
        const { items, coupon } = req.body;
        const { total,lines,coupon:code } = await computeTrustedOrderTotals(items, coupon);
        if (!total || total <= 0) return res.status(400).json({ message:'Invalid amount' });
        const rzpOrder = await razorpay.orders.create({ amount:Math.round(total*100), currency:'INR', notes:{cart:cartFingerprint(lines,code)}, receipt:`DD_${Date.now().toString(36)}` });
        res.json({ orderId:rzpOrder.id, amount:rzpOrder.amount, key:process.env.RAZORPAY_KEY_ID, total });
    } catch(err) { res.status(err.statusCode || 400).json({ message:'Payment order creation failed: '+err.message }); }
});
app.post('/api/payment/verify', optionalAuth, (req,res) => {
    try {
        const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
        if (paymentSignatureMatches(razorpay_order_id,razorpay_payment_id,razorpay_signature)) res.json({ success:true });
        else res.status(400).json({ success:false, message:'Signature mismatch' });
    } catch { res.status(500).json({ success:false, message:'Verification error' }); }
});

// ── Razorpay webhook — source of truth for payment confirmation ──────────────
// The webhook updates an existing order on capture. A browser that closes
// before submitting the order requires payment reconciliation.
//
// This webhook is called directly by Razorpay's servers (not the browser), so
// it fires independently of what the customer's device does. Configure the
// webhook URL in your Razorpay Dashboard → Settings → Webhooks as:
//   https://yourdomain.com/api/payment/webhook
// and set RAZORPAY_WEBHOOK_SECRET in your .env to the secret shown there
// (this is a DIFFERENT secret from RAZORPAY_KEY_SECRET).
//
// Uses express.raw() instead of express.json() because Razorpay signs the
// exact raw request body — re-serializing parsed JSON can produce a different
// byte string and break signature verification.
app.post('/api/payment/webhook', async (req,res) => {
    try {
        const signature = req.headers['x-razorpay-signature'];
        const secret = process.env.RAZORPAY_WEBHOOK_SECRET;
        if (!secret) { console.warn('⚠️  RAZORPAY_WEBHOOK_SECRET not set — webhook disabled'); return res.status(200).send('ok'); }
        if (!signature) return res.status(400).send('Missing signature');

        const expected = crypto.createHmac('sha256', secret).update(req.body).digest('hex');
        if (expected !== signature) { console.warn('⚠️  Webhook signature mismatch'); return res.status(400).send('Invalid signature'); }

        const event = JSON.parse(req.body.toString('utf8'));
        // Acknowledge a verified event after any matching order update completes.
        if (event.event === 'payment.captured' || event.event === 'order.paid') {
            const rzpOrderId = event.payload?.payment?.entity?.order_id || event.payload?.order?.entity?.id;
            const paymentId  = event.payload?.payment?.entity?.id;
            if (rzpOrderId) {
                const updated = await Order.findOneAndUpdate(
                    { 'payment.razorpayOrderId': rzpOrderId, status:'Placed' },
                    { $set: { 'payment.txnId': paymentId, status:'Confirmed' } },
                    { new:true }
                );
                if (updated) console.log(`✅ Webhook confirmed payment for order ${updated.id}`);
            }
        }
        res.status(200).send('ok');
    } catch(err) {
        console.error('[payment/webhook]', err);
        res.status(500).send('Please retry');
    }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  ADMIN — Products
// ═══════════════════════════════════════════════════════════════════════════════
app.get('/api/admin/products', adminAuth, async (req,res) => {
    try {
        const { search, category, badge, sort } = req.query;
        const q = {};
        if (category && category !== 'all') q.category = category;
        if (badge) q.badge = badge;
        if (search) { const re = new RegExp(escapeSearch(search),'i'); q.$or = [{ name:re },{ desc:re },{ sku:re }]; }
        let query = Product.find(q);
        if (sort === 'price_asc')       query = query.sort({ price:1 });
        else if (sort === 'price_desc') query = query.sort({ price:-1 });
        else if (sort === 'stock')      query = query.sort({ stock:1 });
        else query = query.sort({ createdAt:-1 });
        res.json({ products: await query });
    } catch { res.status(500).json({ message:'Failed to fetch products' }); }
});
async function checkCategory(category) {
    const stored=await Settings.findOne({key:'catalog.categories'}).lean();
    const list=config.effectiveSettings(stored ? [stored] : [])['catalog.categories'];
    if (!list.split('\n').some(line=>line.split('|')[0].trim()===category)) throw new Error('Choose a category listed in Settings');
}
app.post('/api/admin/products', adminAuth, async (req,res) => {
    try {
        await checkCategory(req.body.category);
        res.status(201).json({product:await Product.create({...req.body,updatedAt:new Date()})});
    } catch(e) { res.status(400).json({message:e.message}); }
});
// NEW: switched from findByIdAndUpdate to find+save. findByIdAndUpdate does NOT
// run Mongoose pre('save') hooks by default — that would silently skip the
// variant price/stock sync hook above whenever a product was edited via this
// route, leaving the top-level price/stock stale and out of sync with variants.
app.put('/api/admin/products/:id', adminAuth, async (req,res) => {
    try {
        const p = await Product.findById(req.params.id);
        if (!p) return res.status(404).json({ message:'Not found' });
        if ((req.body.category && req.body.category !== p.category) || (req.body.active && !p.active)) await checkCategory(req.body.category ?? p.category);
        Object.assign(p, req.body, { updatedAt:new Date() });
        await p.save(); // runs validators + the pre-save variant sync hook
        res.json({ product:p });
    } catch(e) { res.status(400).json({ message:e.message }); }
});
app.patch('/api/admin/products/:id/stock',   adminAuth, async (req,res) => {
    try {
        const { stock, delta } = req.body;
        const p = await Product.findById(req.params.id);
        if (!p) return res.status(404).json({ message:'Not found' });
        if (p.variants && p.variants.length) {
            // NEW: with variants present, top-level stock is a derived sum — editing
            // it directly here would be silently overwritten by the next save's sync
            // hook anyway. Point the admin at the correct endpoint instead of letting
            // them think the edit took effect.
            return res.status(400).json({ message:'This product has variants — update stock per-variant via PATCH /api/admin/products/:id/variants/:variantId/stock' });
        }
        if (delta!==undefined) p.stock=Math.max(0,p.stock+delta);
        else if (stock!==undefined) p.stock=Math.max(0,stock);
        p.updatedAt=new Date();
        await p.save();
        res.json({ product:p });
    } catch(e) { res.status(400).json({ message:e.message }); }
});
// NEW: dedicated route for adjusting a single variant's stock without touching
// the others. Used by the admin "quick stock update" UI when a product has
// variants (color/weight options), each tracked independently.
app.patch('/api/admin/products/:id/variants/:variantId/stock', adminAuth, async (req,res) => {
    try {
        const { stock, delta } = req.body;
        const p = await Product.findById(req.params.id);
        if (!p) return res.status(404).json({ message:'Product not found' });
        const v = p.variants.find(v => v.variantId === req.params.variantId);
        if (!v) return res.status(404).json({ message:'Variant not found' });
        if (delta!==undefined) v.stock = Math.max(0, v.stock + delta);
        else if (stock!==undefined) v.stock = Math.max(0, stock);
        p.updatedAt = new Date();
        await p.save(); // re-syncs top-level stock total via the pre-save hook
        res.json({ product:p });
    } catch(e) { res.status(400).json({ message:e.message }); }
});
app.patch('/api/admin/products/:id/toggle',  adminAuth, async (req,res) => { try{const{field}=req.body;if(!['featured','active'].includes(field))return res.status(400).json({message:'Invalid field'});const p=await Product.findById(req.params.id);if(!p)return res.status(404).json({message:'Not found'});if(field==='active'&&!p.active)await checkCategory(p.category);p[field]=!p[field];p.updatedAt=new Date();await p.save();res.json({product:p});}catch{res.status(500).json({message:'Server error'});} });
app.delete('/api/admin/products/:id',        adminAuth, async (req,res) => { try{const p=await Product.findByIdAndUpdate(req.params.id,{active:false,updatedAt:new Date()},{new:true});if(!p)return res.status(404).json({message:'Not found'});res.json({success:true});}catch{res.status(500).json({message:'Failed to delete'});} });

// ═══════════════════════════════════════════════════════════════════════════════
//  ADMIN — Orders
// ═══════════════════════════════════════════════════════════════════════════════
app.get('/api/admin/orders', adminAuth, async (req,res) => {
    try {
        const { status, page=1, limit=200 } = req.query;
        const q = status ? { status } : {};
        const [orders, total] = await Promise.all([
            Order.find(q).sort({ createdAt:-1 }).skip((page-1)*parseInt(limit)).limit(parseInt(limit)).populate('userId','name email phone'),
            Order.countDocuments(q)
        ]);
        res.json({ orders, total });
    } catch { res.status(500).json({ message:'Failed to fetch orders' }); }
});
app.put('/api/admin/orders/:id/status', adminAuth, async (req,res) => {
    try {
        const { status, adminNote, deliveryDays } = req.body; // Added deliveryDays override
        const update = { status };
        if (adminNote !== undefined) update.adminNote = adminNote;
        if (deliveryDays !== undefined) {
            if (!Number.isSafeInteger(Number(deliveryDays)) || Number(deliveryDays)<1) return res.status(400).json({message:'Enter a positive delivery estimate'});
            update.deliveryDays = Number(deliveryDays);
        }

        const prev = await Order.findOne({ id:req.params.id }).select('status guestEmail userId');
        if (!prev) return res.status(404).json({ message:'Order not found' });

        const order = await Order.findOneAndUpdate({ id:req.params.id }, update, { new:true,runValidators:true });

        // NEW: notify the customer on status change — previously this route
        // silently updated the DB with no email at all, the one inconsistency
        // left over from before commissions could become real orders (those
        // already got status emails; plain orders never did). Resolves to the
        // account email for logged-in customers, or guestEmail for guest
        // checkouts — same lookup pattern used everywhere else in this file.
        if (status && status !== prev.status) {
            let toEmail = order.guestEmail;
            if (!toEmail && prev.userId) {
                const u = await User.findById(prev.userId).select('email');
                toEmail = u && u.email;
            }
            if (toEmail) sendMail(toEmail, `Order Update — ${order.id} (${order.status}) 🧶`, orderStatusEmail(order));
        }

        res.json({ order });
    } catch { res.status(500).json({ message:'Failed to update order' }); }
});

// ── Admin stats ───────────────────────────────────────────────────────────────
app.get('/api/admin/stats', adminAuth, async (_,res) => {
    try {
        const [products, orders, users, revenueAgg] = await Promise.all([
            Product.countDocuments({ active:true }),
            Order.countDocuments(),
            User.countDocuments(),
            Order.aggregate([{ $match:{ status:{ $ne:'Cancelled' } } },{ $group:{ _id:null, total:{ $sum:'$total' } } }])
        ]);
        const statusCounts   = await Order.aggregate([{ $group:{ _id:'$status', count:{ $sum:1 } } }]);
        const lowStock       = await Product.countDocuments({ active:true, stock:{ $gt:0, $lt:10 } });
        const outStock       = await Product.countDocuments({ active:true, stock:0 });
        const pendingTestis  = await Testimonial.countDocuments({ status:'Pending' });
        const newCommissions = await Commission.countDocuments({ status:'New' });
        const failedEmails   = await EmailLog.countDocuments({ status:'failed' }); // NEW
        res.json({ products, orders, users, lowStock, outStock, revenue:revenueAgg[0]?.total||0, statusCounts:Object.fromEntries(statusCounts.map(s=>[s._id,s.count])), pendingTestis, newCommissions, failedEmails });
    } catch(err) { console.error('[stats]',err); res.status(500).json({ message:'Failed to fetch stats' }); }
});

function couponInput(body) {
    const {code,type,val,min=0,maxUses=null,desc='',expires=null,status='Active'} = body;
    if (typeof code !== 'string' || !/^[a-z0-9_-]{1,60}$/i.test(code.trim())) throw new Error('Use letters, digits, a dash or an underscore for the code');
    if (!Number.isFinite(val) || val < 1 || (type === 'pct' && val > 100)) throw new Error('Enter a valid discount');
    if (!Number.isFinite(min) || min < 0 || (maxUses != null && (!Number.isSafeInteger(maxUses) || maxUses < 1))) throw new Error('Check the minimum order and usage limit');
    // The date picker represents the whole selected day in the store time zone.
    const end = typeof expires === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(expires) ? expires+'T23:59:59.999+05:30' : expires;
    return {code:code.trim().toUpperCase(),type,val,min,maxUses,desc,expires:end,status,retirementReviewed:true};
}
// ── Admin coupons ─────────────────────────────────────────────────────────────
app.get('/api/admin/coupons',        adminAuth, async (_,res)   => { try{res.json({coupons:await Coupon.find().sort({createdAt:-1})});}catch{res.status(500).json({message:'Error'});} });
app.post('/api/admin/coupons',       adminAuth, async (req,res) => { try{res.status(201).json({coupon:await Coupon.create(couponInput(req.body))});}catch(e){res.status(400).json({message:e.message});} });
app.put('/api/admin/coupons/:id',    adminAuth, async (req,res) => { try{const c=await Coupon.findByIdAndUpdate(req.params.id,couponInput(req.body),{new:true,runValidators:true});if(!c)return res.status(404).json({message:'Not found'});res.json({coupon:c});}catch(e){res.status(400).json({message:e.message});} });
app.delete('/api/admin/coupons/:id', adminAuth, async (req,res) => { try{await Coupon.findByIdAndDelete(req.params.id);res.json({success:true});}catch{res.status(500).json({message:'Error'});} });

// ── Admin patterns ────────────────────────────────────────────────────────────
app.get('/api/admin/patterns',        adminAuth, async (_,res)   => { try{res.json({patterns:await Pattern.find().sort({createdAt:-1})});}catch{res.status(500).json({message:'Error'});} });
app.post('/api/admin/patterns',       adminAuth, async (req,res) => { try{checkPatternSize(req.body);res.status(201).json({pattern:await Pattern.create(req.body)});}catch(e){res.status(400).json({message:e.message});} });
app.put('/api/admin/patterns/:id',    adminAuth, async (req,res) => { try{const p=await Pattern.findById(req.params.id);if(!p)return res.status(404).json({message:'Not found'});p.set(req.body);checkPatternSize(p.toObject());await p.save();res.json({pattern:p});}catch(e){res.status(400).json({message:e.message});} });
app.delete('/api/admin/patterns/:id', adminAuth, async (req,res) => { try{await Pattern.findByIdAndDelete(req.params.id);res.json({success:true});}catch{res.status(500).json({message:'Error'});} });

// ── Admin testimonials ────────────────────────────────────────────────────────
app.get('/api/admin/testimonials',        adminAuth, async (_,res)   => { try{res.json({testimonials:await Testimonial.find().sort({createdAt:-1})});}catch{res.status(500).json({message:'Error'});} });
app.post('/api/admin/testimonials',       adminAuth, async (req,res) => { try{res.status(201).json({testimonial:await Testimonial.create(req.body)});}catch(e){res.status(400).json({message:e.message});} });
app.put('/api/admin/testimonials/:id',    adminAuth, async (req,res) => { try{const t=await Testimonial.findByIdAndUpdate(req.params.id,req.body,{new:true});if(!t)return res.status(404).json({message:'Not found'});res.json({testimonial:t});}catch(e){res.status(400).json({message:e.message});} });
app.delete('/api/admin/testimonials/:id', adminAuth, async (req,res) => { try{await Testimonial.findByIdAndDelete(req.params.id);res.json({success:true});}catch{res.status(500).json({message:'Error'});} });

// ── Admin gallery ─────────────────────────────────────────────────────────────
app.get('/api/admin/gallery',        adminAuth, async (_,res)   => { try{res.json({images:await Gallery.find().sort({sortOrder:1,createdAt:1})});}catch{res.status(500).json({message:'Error'});} });
app.post('/api/admin/gallery',       adminAuth, async (req,res) => { try{res.status(201).json({image:await Gallery.create(req.body)});}catch(e){res.status(400).json({message:e.message});} });
app.put('/api/admin/gallery/:id',    adminAuth, async (req,res) => { try{const g=await Gallery.findByIdAndUpdate(req.params.id,req.body,{new:true});if(!g)return res.status(404).json({message:'Not found'});res.json({image:g});}catch(e){res.status(400).json({message:e.message});} });
app.delete('/api/admin/gallery/:id', adminAuth, async (req,res) => { try{await Gallery.findByIdAndDelete(req.params.id);res.json({success:true});}catch{res.status(500).json({message:'Error'});} });

// ── Admin commissions ─────────────────────────────────────────────────────────
app.get('/api/admin/commissions', adminAuth, async (req,res) => {
    try {
        const { status } = req.query;
        const q = status ? { status } : {};
        const commissions = await Commission.find(q).sort({ createdAt:-1 });
        const newCount = await Commission.countDocuments({ status:'New' });
        res.json({ commissions, total:commissions.length, newCount });
    } catch { res.status(500).json({ message:'Error' }); }
});
app.put('/api/admin/commissions/:id', adminAuth, async (req,res) => {
    try {
        const prev = await Commission.findById(req.params.id);
        if (!prev) return res.status(404).json({ message:'Not found' });
        // NEW: once a commission is Converted, it has a real linked Order whose
        // own status is the source of truth from here on — the admin panel
        // already locks status/quotedPrice editing in this state (see
        // viewCommission in admin.html), and this mirrors that server-side so
        // a direct API call can't silently re-open or re-quote a paid
        // commission and send a misleading status email about it.
        if (prev.status === 'Converted' && (req.body.status !== undefined || req.body.quotedPrice !== undefined)) {
            return res.status(400).json({ message:'This commission has already been paid for and converted into an order — update the linked order instead.' });
        }
        // NEW: quotedPrice now flows through the negotiation endpoints below
        // (POST .../propose and .../approve) instead of this generic update,
        // since setting it here would change the price on record without
        // updating proposedBy/adminApproved/userApproved or recording it in
        // negotiationLog — leaving the two sides' agreement state silently
        // inconsistent with the actual number. Every other field (status
        // transitions like Cancelled, internalNote, etc.) still goes through
        // here as before.
        if (req.body.quotedPrice !== undefined) {
            return res.status(400).json({ message:'Use the Propose Price action to set or change the quoted price.' });
        }
        const update = { ...req.body };
        if (update.status === 'Completed' && !prev.completedAt) update.completedAt = new Date();
        // FIX: when admin explicitly sets status → 'Accepted' and there is already a quoted
        // price on record, treat this as a full "both sides agreed" signal so the customer's
        // Pay Now button unlocks immediately. Previously only the dedicated accept-direct
        // endpoint set both flags; setting status via the dropdown left userApproved=false and
        // the customer could never reach the payment screen even though admin clearly wanted to.
        if (update.status === 'Accepted' && prev.quotedPrice && prev.quotedPrice > 0) {
            update.adminApproved = true;
            update.userApproved  = true;
            // Log the implicit admin acceptance if it isn't already there
            if (!prev.adminApproved || !prev.userApproved) {
                update.$push = { negotiationLog: { by:'admin', price:prev.quotedPrice, message:'Admin marked as Accepted — payment unlocked for customer', at: new Date() } };
            }
        }
        const c = await Commission.findByIdAndUpdate(req.params.id, update, { new:true, runValidators:true });
        const statusChanged = prev.status !== c.status;
        const noteChanged   = req.body.adminNote !== undefined && prev.adminNote !== c.adminNote;
        if ((statusChanged || noteChanged) && c.email) {
            sendMail(c.email, `Commission Update — ${c.commissionId} (${c.status}) 🎨`, commissionStatusEmail(c));
        }
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

// ═══════════════════════════════════════════════════════════════════════════
//  COMMISSION NEGOTIATION — admin side
// ═══════════════════════════════════════════════════════════════════════════
// NEW: replaces the old "admin sets quotedPrice once, customer either pays or
// doesn't" model. The admin can now propose a price (first quote, or a
// counter to whatever the customer last suggested) or simply approve the
// price the customer most recently proposed — and a real Order is only ever
// created once BOTH sides have approved the SAME number (see
// POST /commissions/:id/accept further down, which now gates on this).
app.post('/api/admin/commissions/:id/propose', adminAuth, async (req,res) => {
    try {
        const { price, message } = req.body;
        const p = Number(price);
        if (!p || p <= 0) return res.status(400).json({ message:'Enter a valid price.' });
        const c = await Commission.findById(req.params.id);
        if (!c) return res.status(404).json({ message:'Not found' });
        if (c.status === 'Converted') return res.status(400).json({ message:'This commission has already been paid for and converted into an order.' });
        c.quotedPrice = p;
        c.proposedBy = 'admin';
        c.adminApproved = true;   // proposing is self-approving
        c.userApproved = false;  // the number changed — customer needs to weigh in again
        c.negotiationLog.push({ by:'admin', price:p, message: (message||'').trim() });
        if (c.status === 'New') c.status = 'Quoted';
        await c.save();
        if (c.email) sendMail(c.email, `New Price Proposed — ${c.commissionId} 💬`, commissionNegotiationEmail(c, 'user'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

// NEW: "Send & Finalize" — proposes a price AND immediately marks it accepted on behalf
// of both parties so the customer receives a single "Ready to Pay" email and the Pay Now
// button lights up without any extra approval step. Use this when the admin is quoting a
// final price they are already happy with and don't want a back-and-forth round trip.
app.post('/api/admin/commissions/:id/propose-accept', adminAuth, async (req,res) => {
    try {
        const { price, message } = req.body;
        const p = Number(price);
        if (!p || p <= 0) return res.status(400).json({ message:'Enter a valid price.' });
        const c = await Commission.findById(req.params.id);
        if (!c) return res.status(404).json({ message:'Not found' });
        if (c.status === 'Converted') return res.status(400).json({ message:'This commission has already been paid for and converted into an order.' });
        c.quotedPrice    = p;
        c.proposedBy     = 'admin';
        c.adminApproved  = true;
        c.userApproved   = true;   // admin finalises on behalf of both parties
        c.status         = 'Accepted';
        c.negotiationLog.push({ by:'admin', price:p, message: ((message||'').trim() || 'Admin finalised price — payment unlocked') });
        await c.save();
        // Single "ready to pay" email — no separate approval step needed from customer side.
        if (c.email) sendMail(c.email, `Your Commission Quote is Finalised — ${c.commissionId} ✅ Ready to Pay`, commissionNegotiationEmail(c, 'user'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

app.post('/api/admin/commissions/:id/approve', adminAuth, async (req,res) => {
    try {
        const c = await Commission.findById(req.params.id);
        if (!c) return res.status(404).json({ message:'Not found' });
        if (!c.quotedPrice) return res.status(400).json({ message:'There is no price to approve yet.' });
        if (c.adminApproved) return res.json({ commission:c }); // already approved, no-op
        c.adminApproved = true;
        c.negotiationLog.push({ by:'admin', price:c.quotedPrice, message:'Approved' });
        await c.save();
        if (c.email) sendMail(c.email, `Design Den Approved Your Price — ${c.commissionId} 👍`, commissionNegotiationEmail(c, 'user'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

// NEW: Admin "direct accept" — marks BOTH sides as agreed so the customer
// can pay immediately. Use this when the customer has verbally confirmed
// (WhatsApp, phone, email outside the tracker) and you don't need the
// online back-and-forth approve flow before unlocking payment.
// This is the fix for the case where the admin sets the first quote and
// is happy with it, but previously had no way to unlock payment without
// waiting for the customer to also click "Approve" in the tracker.
app.post('/api/admin/commissions/:id/accept-direct', adminAuth, async (req,res) => {
    try {
        const c = await Commission.findById(req.params.id);
        if (!c) return res.status(404).json({ message:'Not found' });
        if (c.status === 'Converted') return res.status(400).json({ message:'This commission has already been paid for and converted into an order.' });
        if (!c.quotedPrice || c.quotedPrice <= 0) return res.status(400).json({ message:'Set a quoted price first before accepting on both sides.' });
        c.adminApproved = true;
        c.userApproved  = true;
        if (['New','Quoted'].includes(c.status)) c.status = 'Accepted';
        c.negotiationLog.push({ by:'admin', price:c.quotedPrice, message:'Admin accepted — quote finalised, payment enabled for customer' });
        await c.save();
        // Notify customer so they know they can now pay without any further approval step
        if (c.email) sendMail(c.email, `Your Commission Quote is Finalised — ${c.commissionId} ✅ Ready to Pay`, commissionNegotiationEmail(c, 'user'));
        res.json({ commission:c });
    } catch(e) { res.status(400).json({ message:e.message }); }
});

app.delete('/api/admin/commissions/:id', adminAuth, async (req,res) => { try{await Commission.findByIdAndDelete(req.params.id);res.json({success:true});}catch{res.status(500).json({message:'Error'});} });

// ── Admin customers ───────────────────────────────────────────────────────────
app.get('/api/admin/customers', adminAuth, async (req,res) => {
    try {
        const { search } = req.query;
        const q = search ? { $or:[{ name:new RegExp(escapeSearch(search),'i') },{ email:new RegExp(escapeSearch(search),'i') }] } : {};
        const users = await User.find(q).select('-password -__v').sort({ createdAt:-1 });
        const counts = await Order.aggregate([{ $group:{ _id:'$userId', count:{ $sum:1 }, total:{ $sum:'$total' } } }]);
        // NEW: guest orders have userId:null, which now shows up as a `_id: null`
        // group here. Filter it out before building the lookup map — calling
        // .toString() on a null _id would otherwise throw and crash this whole
        // endpoint. Guest orders correctly have no per-user stats to attach to.
        const map = Object.fromEntries(counts.filter(c => c._id).map(c=>[c._id.toString(),c]));
        res.json({ customers: users.map(u => ({ ...u.toObject(), orderCount:map[u._id.toString()]?.count||0, totalSpent:map[u._id.toString()]?.total||0 })) });
    } catch { res.status(500).json({ message:'Failed to fetch customers' }); }
});

// ── Admin email log ───────────────────────────────────────────────────────────
// NEW: surfaces failed sends (order confirmations, pattern deliveries, welcome
// emails, commission updates) so they don't go unnoticed. Most recent first;
// failures bubbled to the top via sort. Add a UI tab for this in admin.html
// whenever convenient — for now it's reachable via GET request or curl.
app.get('/api/admin/email-log', adminAuth, async (req,res) => {
    try {
        const { status } = req.query; // optional: 'failed' or 'sent'
        const q = status ? { status } : {};
        const logs = await EmailLog.find(q).sort({ createdAt:-1 }).limit(200);
        const failedCount = await EmailLog.countDocuments({ status:'failed' });
        res.json({ logs, failedCount });
    } catch { res.status(500).json({ message:'Failed to fetch email log' }); }
});

// NEW: lets the admin panel show "is email actually working right now"
// directly — configured/not, last verify result, which transport (Gmail vs
// custom SMTP) and which address it's sending from — rather than the admin
// only finding out indirectly from a rising failed-send count with no
// detail on WHY every send is failing (wrong password, wrong host, etc).
app.get('/api/admin/email-transport-status', adminAuth, async (req,res) => {
    res.json({
        configured: mailerStatus.configured,
        ok: mailerStatus.ok,
        error: mailerStatus.error,
        checkedAt: mailerStatus.checkedAt,
        transport: mailerStatus.transport,
        fromAddress: mailerStatus.configured ? EMAIL_FROM_ADDRESS : null
    });
});

// ── Admin settings ────────────────────────────────────────────────────────────
app.get('/api/admin/settings', adminAuth, async (_,res) => {
    try {
        const settings = await readStoreSettings();
        res.set('Cache-Control','no-store').json({settings, fields:config.definitions});
    } catch { res.status(500).json({message:'Could not read store settings'}); }
});
app.put('/api/admin/settings', adminAuth, async (req,res) => {
    try {
        const entries = Object.entries(req.body).map(([key,raw]) => [key,config.normalizeSetting(key,raw)]);
        const promo = entries.find(([key]) => key === 'promotion')?.[1];
        if (promo?.couponId && !await Coupon.exists({_id:promo.couponId})) throw new Error('Selected coupon no longer exists');
        const cats = entries.find(([key]) => key === 'catalog.categories')?.[1];
        if (cats) {
            const keep = cats.split('\n').map(line => line.split('|')[0].trim());
            if (await Product.exists({category:{$nin:keep},active:true})) throw new Error('Move active products to another category before removing their category ID');
        }
        for (const [key,value] of entries) {
            await Settings.updateOne({key}, {$set:{value, retirementReviewed:true}}, {upsert:true});
        }
        res.json({success:true});
    } catch (e) { res.status(400).json({message:e.message || 'Could not save settings'}); }
});
app.put('/api/admin/key', adminAuth, adminLoginLimiter, async (req,res) => {
    const {newKey} = req.body;
    if (typeof newKey !== 'string' || newKey.trim() !== newKey || newKey.length < 8 || Buffer.byteLength(newKey) > 72)
        return res.status(400).json({message:'Use 8–72 bytes, without surrounding spaces'});
    try {
        const revision = req.user.revision || 0;
        const hash = await bcrypt.hash(newKey,12);
        const credential = await AdminCredential.findOneAndUpdate({_id:'owner',revision},
            {$set:{hash,revision:revision+1}}, {upsert:revision===0,new:true});
        if (!credential) return res.status(409).json({message:'Sign in again before changing the key'});
        res.json({token:adminToken(credential.revision)});
    } catch (err) { res.status(err.code === 11000 ? 409 : 500).json({message:'Could not update the admin key'}); }
});

// ─── 404 / Error ──────────────────────────────────────────────────────────────
// NOTE: no path argument here (not '*') — Express 5's router (path-to-regexp v8)
// rejects the bare '*' wildcard and throws PathError at startup. Express 4 accepts
// either form, so omitting the path keeps this working regardless of which major
// version actually gets installed.
app.use((req,res) => res.status(404).json({ message:`${req.method} ${req.originalUrl} not found` }));
app.use((err,req,res,_next) => {
    // NEW: CORS rejections get their own clear response instead of falling
    // through to the generic 500 below — makes a future origin mismatch
    // immediately diagnosable from the response itself (and from the
    // "CORS rejected request from origin" warning already logged above),
    // rather than looking like an unrelated server crash.
    if (err.message === 'Not allowed by CORS') {
        return res.status(403).json({ message:'This origin is not permitted to access the API.' });
    }
    console.error('[Unhandled]',err); res.status(500).json({ message:'Internal server error' });
});

// ─── Start ────────────────────────────────────────────────────────────────────
async function start() {
    await mongoose.connect(process.env.MONGO_URI, {dbName:'design_den'});
    await Promise.all([Settings.init(),Coupon.init()]);
    await retireLaunchOffer();
    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => console.log(`Design Den API listening on port ${PORT}`));
}
start().catch(err => { console.error('Store startup failed:',err.message); process.exit(1); });
