import { forwardRef } from 'react';
import { cva } from 'class-variance-authority';
import clsx from 'clsx';

export const buttonVariants = cva('ui-btn', {
  variants: {
    variant: {
      primary: 'ui-btn-primary',
      secondary: 'ui-btn-secondary',
      ghost: 'ui-btn-ghost',
      accent: 'ui-btn-accent',
      danger: 'ui-btn-danger',
      'danger-solid': 'ui-btn-danger-solid',
    },
    size: {
      sm: 'ui-btn-sm',
      md: 'ui-btn-md',
      lg: 'ui-btn-lg',
      icon: 'ui-btn-icon',
      'icon-sm': 'ui-btn-icon-sm',
    },
  },
  defaultVariants: {
    variant: 'secondary',
    size: 'md',
  },
});

export const Button = forwardRef(function Button(
  { className, variant, size, type = 'button', ...props },
  ref
) {
  return (
    <button
      ref={ref}
      type={type}
      className={clsx(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
});
