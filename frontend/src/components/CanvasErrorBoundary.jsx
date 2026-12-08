import { Component } from 'react';

/**
 * Fallback CSS Gradient Background if WebGL fails or is unsupported.
 */
export function WebGLFallbackBackground() {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0"
      style={{
        background:
          'radial-gradient(circle at 20% 20%, rgba(107, 79, 187, 0.25), transparent 52%), radial-gradient(circle at 80% 72%, rgba(42, 27, 78, 0.68), transparent 56%), #07050D',
      }}
    />
  );
}

/**
 * Error Boundary wrapping the Three.js Canvas so shader/context issues never crash the UI.
 */
export default class CanvasErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return <WebGLFallbackBackground />;
    }
    return this.props.children;
  }
}
