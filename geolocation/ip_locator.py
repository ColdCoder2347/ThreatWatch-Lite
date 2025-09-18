import requests

def get_geolocations_for_ips(ip_list):
    geo_data = []
    
    for ip in ip_list:
        try:
            response = requests.get(f"https://ipinfo.io/{ip}/json")  
            data = response.json()

            if 'loc' in data:
                loc = data['loc'].split(',')
                latitude = float(loc[0])
                longitude = float(loc[1])

                geo_data.append({"ip": ip, "latitude": latitude, "longitude": longitude})
            else:
                geo_data.append({"ip": ip, "latitude": None, "longitude": None})
                print(f"Geolocation data not found for IP: {ip}")
        
        except Exception as e:
            print(f"Error fetching geolocation for IP {ip}: {e}")
            geo_data.append({"ip": ip, "latitude": None, "longitude": None})
    
    return geo_data
