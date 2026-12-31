import argparse, json, logging, sys
from .config import Config
from .demo_data import seed_demo
from .errors import FraudError
from .server import serve
from .service import FraudService
from .store import JsonStore
def main(argv=None):
    logging.basicConfig(level=logging.INFO,format="%(levelname)s %(name)s %(message)s")
    ap=argparse.ArgumentParser(prog="fraud-engine",description="Fintech fraud detection engine")
    ap.add_argument("--data",help="JSON data file (default: FRAUD_DATA or data/fraud.json)")
    sub=ap.add_subparsers(dest="cmd",required=True)
    # --data is accepted before or after the subcommand.
    common=argparse.ArgumentParser(add_help=False)
    common.add_argument("--data",default=argparse.SUPPRESS,
                        help="JSON data file (default: FRAUD_DATA or data/fraud.json)")
    sub.add_parser("demo",parents=[common],help="seed labelled demo data and show flagged transactions + analytics")
    s=sub.add_parser("serve",parents=[common],help="run REST API + web demo UI"); s.add_argument("--host"); s.add_argument("--port",type=int); s.add_argument("--seed-demo",action="store_true")
    sub.add_parser("analytics",parents=[common]); sub.add_parser("cases",parents=[common])
    a=sub.add_parser("assess",parents=[common],help="assess one transaction given as JSON"); a.add_argument("json")
    ac=sub.add_parser("account",parents=[common]); ac.add_argument("account_id")
    args=ap.parse_args(argv)
    try:
        cfg=Config.from_env()
        if args.cmd=="serve":
            cfg=Config(host=args.host or cfg.host,
                       port=cfg.port if args.port is None else args.port,
                       data_path=args.data or cfg.data_path,
                       review_threshold=cfg.review_threshold,
                       block_threshold=cfg.block_threshold)
            serve(cfg,seed=args.seed_demo); return 0
        svc=FraudService(JsonStore(args.data or cfg.data_path),cfg.review_threshold,cfg.block_threshold)
        if args.cmd=="demo":
            out=seed_demo(svc)
            if out.get("already_seeded"):
                print("Demo data already seeded in this data file; "
                      "use a fresh --data path to re-seed.")
            print("Flagged demo transactions:")
            for f in out.get("flagged",[]): print(f"  score={f['score']:>3} decision={f['decision']:<6} reasons={', '.join(f['reasons'])}")
            print("\nAnalytics:"); print(json.dumps(out["analytics"],indent=2))
            print("\nOpen cases:",len(svc.list_cases("open")))
        elif args.cmd=="analytics": print(json.dumps(svc.analytics(),indent=2))
        elif args.cmd=="cases": print(json.dumps(svc.list_cases(),indent=2))
        elif args.cmd=="assess": print(json.dumps(svc.assess(json.loads(args.json)),indent=2))
        elif args.cmd=="account": print(json.dumps(svc.account_view(args.account_id),indent=2))
        return 0
    except FraudError as e:
        print(f"error: {e}",file=sys.stderr); return 2
    except json.JSONDecodeError:
        print("error: argument is not valid JSON",file=sys.stderr); return 2
    except (ValueError,OSError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
if __name__=="__main__": raise SystemExit(main())
