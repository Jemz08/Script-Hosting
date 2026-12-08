import clsx from 'clsx';

export function Keycap({ children, className }) {
  return <kbd className={clsx('ui-keycap', className)}>{children}</kbd>;
}
