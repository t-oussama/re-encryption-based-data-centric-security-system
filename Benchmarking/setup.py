"""Render the Trusted Authority configuration of a benchmark run (config.yaml).

Usage:  python setup.py [--block-size 512] [--chunk-size 1048576] [--policy lazy]
                       [--window 300] [--no-tls]
"""
import argparse
import os


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--block-size', type=int, default=512, help='cipher block size in bytes (>= 32)')
    parser.add_argument('--chunk-size', type=int, default=1048576, help='plaintext bytes per chunk')
    parser.add_argument('--policy', default='lazy', choices=('strict', 'lazy', 'ttl-afu'))
    parser.add_argument('--window', type=float, default=300, help='access window in seconds (maxAccessWindow)')
    parser.add_argument('--no-tls', action='store_true', help='disable TLS (isolated hosts only)')
    args = parser.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, 'ta-config-template.yaml')) as f:
        template = f.read()
    values = {'$BLOCK_SIZE': str(args.block_size), '$CHUNK_SIZE': str(args.chunk_size), '$POLICY': args.policy,
              '$MAX_ACCESS_WINDOW': str(args.window), '$TLS': 'false' if args.no_tls else 'true'}
    config = template
    for placeholder, value in values.items():
        config = config.replace(placeholder, value)
    with open(os.path.join(here, 'config.yaml'), 'w') as f:
        f.write(config)
    print('wrote Benchmarking/config.yaml:', ' '.join(f'{k[1:].lower()}={v}' for k, v in values.items()))


if __name__ == '__main__':
    main()
