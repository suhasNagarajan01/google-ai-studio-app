import math
import re
import time
import functools
from datetime import timedelta
import requests
from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse
from django.utils import timezone
from django.contrib.auth.models import User
from django.db import transaction

from .models import Profile, Job, Review, WalletTransaction, AuditLog

PIN_REGEX = re.compile(r'^[1-9][0-9]{5}$')

EXACT_PIN_COORDS = {
    '110001': (28.6315, 77.2167, 'Connaught Place, Central Delhi, Delhi'),
    '110020': (28.5355, 77.2732, 'Okhla, South Delhi, Delhi'),
    '110085': (28.7162, 77.1170, 'Rohini, North West Delhi, Delhi'),
    '201301': (28.5708, 77.3261, 'Sector 18, Noida, Uttar Pradesh'),
    '122001': (28.4595, 77.0266, 'Gurugram, Haryana'),
    '400001': (18.9388, 72.8354, 'Fort, Mumbai, Maharashtra'),
    '400053': (19.1363, 72.8277, 'Andheri West, Mumbai, Maharashtra'),
    '560001': (12.9716, 77.5946, 'MG Road, Bengaluru, Karnataka'),
    '560034': (12.9352, 77.6245, 'Koramangala, Bengaluru, Karnataka'),
    '302001': (26.9124, 75.7873, 'MI Road, Jaipur, Rajasthan'),
    '700001': (22.5726, 88.3639, 'BBD Bagh, Kolkata, West Bengal'),
    '600001': (13.0827, 80.2707, 'Parrys, Chennai, Tamil Nadu'),
    '500001': (17.3850, 78.4867, 'Abids, Hyderabad, Telangana'),
    '411001': (18.5204, 73.8567, 'Camp, Pune, Maharashtra'),
}

PREFIX3_COORDS = {
    '110': (28.6139, 77.2090, 'Delhi', 'Delhi'),
    '122': (28.4595, 77.0266, 'Gurugram', 'Haryana'),
    '160': (30.7333, 76.7794, 'Chandigarh', 'Chandigarh'),
    '201': (28.6280, 77.3649, 'Gautam Buddha Nagar', 'Uttar Pradesh'),
    '226': (26.8467, 80.9462, 'Lucknow', 'Uttar Pradesh'),
    '302': (26.9124, 75.7873, 'Jaipur', 'Rajasthan'),
    '380': (23.0225, 72.5714, 'Ahmedabad', 'Gujarat'),
    '400': (19.0760, 72.8777, 'Mumbai', 'Maharashtra'),
    '411': (18.5204, 73.8567, 'Pune', 'Maharashtra'),
    '500': (17.3850, 78.4867, 'Hyderabad', 'Telangana'),
    '560': (12.9716, 77.5946, 'Bengaluru', 'Karnataka'),
    '600': (13.0827, 80.2707, 'Chennai', 'Tamil Nadu'),
    '700': (22.5726, 88.3639, 'Kolkata', 'West Bengal'),
    '800': (25.5941, 85.1376, 'Patna', 'Bihar'),
}


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none';"
        )
        return response


def rate_limit(key_prefix: str, limit: int = 25, window_sec: int = 900):
    def decorator(view_fn):
        @functools.wraps(view_fn)
        def wrapper(request, *args, **kwargs):
            ip = request.META.get('HTTP_X_FORWARDED_FOR', request.META.get('REMOTE_ADDR', 'local')).split(',')[0].strip()
            cache_key = f"rl:{key_prefix}:{ip}"
            now = time.time()
            history = [t for t in cache.get(cache_key, []) if now - t < window_sec]
            if len(history) >= limit:
                return JsonResponse({'error': 'Rate limit exceeded. Please wait before retrying.'}, status=429)
            history.append(now)
            cache.set(cache_key, history, timeout=window_sec)
            return view_fn(request, *args, **kwargs)
        return wrapper
    return decorator


def sanitize_text(val: str, max_len: int = 120) -> str:
    cleaned = re.sub(r'[<>]', '', str(val or ''))
    return re.sub(r'\s+', ' ', cleaned).strip()[:max_len]


def is_valid_pincode(pin: str) -> bool:
    return bool(PIN_REGEX.match(str(pin or '').strip()))


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lng = math.radians(lng2 - lng1)
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(d_lng / 2) ** 2
    )
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def resolve_india_pincode(pin: str):
    pin = str(pin or '').strip()
    if not is_valid_pincode(pin):
        return None

    cached = cache.get(f'pin:{pin}')
    if cached:
        return cached

    locality = None
    district = ''
    state = ''
    post_offices = []
    source = 'India Post PIN API'

    try:
        resp = requests.get(f'https://api.postalpincode.in/pincode/{pin}', timeout=3.5)
        if resp.ok:
            data = resp.json()
            if isinstance(data, list) and data[0].get('Status') == 'Success' and data[0].get('PostOffice'):
                offices = data[0]['PostOffice']
                post_offices = [o['Name'] for o in offices[:5]]
                district = offices[0].get('District', '')
                state = offices[0].get('State', '')
                locality = f"{offices[0]['Name']}, {district}, {state}"
    except requests.RequestException:
        pass

    lat = lng = None
    coord_source = 'Estimated PIN Centroid'

    if pin in EXACT_PIN_COORDS:
        lat, lng, fallback_loc = EXACT_PIN_COORDS[pin]
        locality = locality or fallback_loc
        coord_source = 'Verified Coordinates'

    g_key = getattr(settings, 'GOOGLE_MAPS_API_KEY', '')
    if (lat is None or lng is None) and g_key:
        try:
            g_resp = requests.get(
                'https://maps.googleapis.com/maps/api/geocode/json',
                params={'components': f'postal_code:{pin}|country:IN', 'key': g_key},
                timeout=3.5,
            )
            if g_resp.ok:
                results = g_resp.json().get('results', [])
                if results:
                    loc = results[0]['geometry']['location']
                    lat, lng = loc['lat'], loc['lng']
                    locality = locality or results[0].get('formatted_address')
                    coord_source = 'Google Maps Geocoding'
        except requests.RequestException:
            pass

    if lat is None or lng is None:
        try:
            n_resp = requests.get(
                'https://nominatim.openstreetmap.org/search',
                params={'postalcode': pin, 'country': 'India', 'format': 'json', 'limit': 1},
                headers={'User-Agent': 'RojgarSetu-Django/2.0'},
                timeout=3.0,
            )
            if n_resp.ok and n_resp.json():
                item = n_resp.json()[0]
                lat, lng = float(item['lat']), float(item['lon'])
                coord_source = 'OpenStreetMap Nominatim'
        except requests.RequestException:
            pass

    if lat is None or lng is None:
        p3 = pin[:3]
        if p3 in PREFIX3_COORDS:
            b_lat, b_lng, b_dist, b_state = PREFIX3_COORDS[p3]
            offset = ((int(pin[3:]) % 40) - 20) * 0.0025
            lat, lng = b_lat + offset, b_lng - offset
            locality = locality or f"{b_dist}, {b_state} (PIN {pin})"
        elif locality:
            seed = int(pin[1:])
            lat = 21.1458 + ((seed % 100) - 50) * 0.05
            lng = 79.0882 + (((seed >> 3) % 100) - 50) * 0.05

    if not locality or lat is None or lng is None:
        return None

    result = {
        'pincode': pin,
        'locality': locality,
        'district': district,
        'state': state,
        'postOffices': post_offices,
        'lat': round(lat, 5),
        'lng': round(lng, 5),
        'source': f'{source} + {coord_source}',
    }
    cache.set(f'pin:{pin}', result, timeout=3600)
    return result


def compute_route_distance(origin: dict, dest: dict) -> dict:
    g_key = getattr(settings, 'GOOGLE_MAPS_API_KEY', '')
    if g_key:
        try:
            resp = requests.post(
                'https://routes.googleapis.com/directions/v2:computeRoutes',
                headers={
                    'Content-Type': 'application/json',
                    'X-Goog-Api-Key': g_key,
                    'X-Goog-FieldMask': 'routes.distanceMeters,routes.duration',
                },
                json={
                    'origin': {'location': {'latLng': {'latitude': origin['lat'], 'longitude': origin['lng']}}},
                    'destination': {'location': {'latLng': {'latitude': dest['lat'], 'longitude': dest['lng']}}},
                    'travelMode': 'DRIVE',
                    'routingPreference': 'TRAFFIC_AWARE',
                },
                timeout=4.0,
            )
            if resp.ok:
                routes = resp.json().get('routes', [])
                if routes and 'distanceMeters' in routes[0]:
                    km = round(routes[0]['distanceMeters'] / 1000.0, 2)
                    secs = int(str(routes[0].get('duration', '0s')).rstrip('s') or 0)
                    eta = max(2, round(secs / 60)) if secs else max(3, round(km * 2.4))
                    return {'distanceKm': km, 'etaMinutes': eta, 'provider': 'Google Maps Routes API v2'}
        except requests.RequestException:
            pass

    straight = haversine_km(origin['lat'], origin['lng'], dest['lat'], dest['lng'])
    road_km = round(straight * 1.25, 2)
    eta = max(3, round((road_km / 26.0) * 60))
    return {
        'distanceKm': road_km,
        'etaMinutes': eta,
        'provider': 'Haversine Road Estimate (Add GOOGLE_MAPS_API_KEY for live Google Routes)',
    }


def ensure_demo_seeded():
    """Idempotently seeds demo accounts, jobs, and verified reviews when DB is empty."""
    if Profile.objects.exists():
        return

    with transaction.atomic():
        worker_user = User.objects.create_user(
            username='ramesh.worker@rojgarsetu.in',
            email='ramesh.worker@rojgarsetu.in',
            password='Worker@2026!',
        )
        worker_profile = Profile.objects.create(
            user=worker_user,
            full_name='Ramesh Kumar',
            role='worker',
            pincode='110001',
            locality='Connaught Place, Central Delhi, Delhi',
            lat=28.6315,
            lng=77.2167,
            skill='Mason & Tile Work',
            rating=4.9,
            review_count=1,
            completed_shifts=34,
            wallet_balance=1850,
        )

        employer_user = User.objects.create_user(
            username='anita.contractor@rojgarsetu.in',
            email='anita.contractor@rojgarsetu.in',
            password='Employer@2026!',
        )
        Profile.objects.create(
            user=employer_user,
            full_name='Anita Sharma (Setu Infra)',
            role='employer',
            pincode='110020',
            locality='Okhla Industrial Area, South Delhi, Delhi',
            lat=28.5355,
            lng=77.2732,
            skill='Residential & Commercial Contractor',
            rating=4.8,
            review_count=1,
            completed_shifts=62,
            wallet_balance=12500,
        )

        # Open Priority & Broadcast Jobs
        Job.objects.create(
            employer=employer_user,
            title='Boundary Wall Plastering (1-Day Shift)',
            category='Masonry',
            daily_wage=950,
            pincode='110001',
            locality='Barakhamba Road, Central Delhi, Delhi',
            lat=28.6289,
            lng=77.2244,
            radius_km=5,
            priority_minutes=20,
            escrow_locked=950,
        )
        Job.objects.create(
            employer=employer_user,
            title='Electrical Conduit & Switchboard Setup',
            category='Electrical',
            daily_wage=1100,
            pincode='110020',
            locality='Okhla Phase II, South Delhi, Delhi',
            lat=28.5355,
            lng=77.2732,
            radius_km=6,
            priority_minutes=15,
            escrow_locked=1100,
        )
        old_job = Job.objects.create(
            employer=employer_user,
            title='Warehouse Material Loading & Sorting',
            category='Helper / Logistics',
            daily_wage=750,
            pincode='201301',
            locality='Sector 18, Noida, Uttar Pradesh',
            lat=28.5708,
            lng=77.3261,
            radius_km=10,
            priority_minutes=1,
            escrow_locked=750,
        )
        Job.objects.filter(id=old_job.id).update(created_at=timezone.now() - timedelta(minutes=10))

        # Seed 1 Completed Job + Two-Way Verified Reviews so Reviews are visible immediately
        done_job = Job.objects.create(
            employer=employer_user,
            title='Marble Flooring Grouting & Polish',
            category='Masonry',
            daily_wage=1050,
            pincode='110001',
            locality='Connaught Place, Central Delhi, Delhi',
            lat=28.6315,
            lng=77.2167,
            radius_km=5,
            priority_minutes=20,
            status='completed',
            escrow_locked=0,
            assigned_worker=worker_user,
            completion_otp='482910',
        )

        Review.objects.create(
            job=done_job,
            reviewer=employer_user,
            reviewee=worker_user,
            rating=5,
            tags='Punctual, Clean Finish',
            comment='Ramesh arrived on time via 110001 alert and finished the marble grouting cleanly.',
        )
        Review.objects.create(
            job=done_job,
            reviewer=worker_user,
            reviewee=employer_user,
            rating=5,
            tags='Instant OTP Pay, Safe Site',
            comment='Tools were ready on site and ₹1,050 escrow was released immediately after OTP.',
        )

        WalletTransaction.objects.create(user=worker_user, tx_type='credit', amount=1850, note='Verified shift earnings balance')
        WalletTransaction.objects.create(user=employer_user, tx_type='credit', amount=12500, note='Employer escrow funding wallet')
        AuditLog.objects.create(user=worker_user, event='Verified via PIN 110001')
        AuditLog.objects.create(user=employer_user, event='Employer KYC active')
